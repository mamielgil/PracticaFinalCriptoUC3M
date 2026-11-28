from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import serialization,hashes
from cryptography.x509.oid import NameOID, ExtendedKeyUsageOID
from cryptography import x509
import datetime
from app import BASE_DIR, db
from app.models import CA
import sqlalchemy as sa

# Esta parte es la que crea la CA_Root
CA_PATH_DIR = BASE_DIR / 'CA_data' / 'CA_root'
CA_PRIV_PATH = CA_PATH_DIR/ 'CA_root_priv.pem'
CA_PUB_PATH = CA_PATH_DIR / 'CA_root_pub.pem'

SUBCA_BASE_DIR = BASE_DIR / 'CA_data'/'SubCAs'
NOMBRES_SUBCA = ["SubCA 1", "SubCA 2"]

# Ponemos la clave hardcodeada aquí, no es buena práctica pero fue sugerido en 
# clase para poder tener una inicialización automática
CLAVE_PIN_ROOT = "2711"

class CA_root:
    _instance = None
    def __init__(self):

        self.firma_publica = None
        self.nombre = "Root CA"
        self.priv_path = CA_PRIV_PATH
        self.pub_path = CA_PUB_PATH
        self.pin = CLAVE_PIN_ROOT

    # Cuando se crea la instancia es cuando se crea su certificado si no existe aún
        if not self.priv_path.exists():
            self.generar_mi_certificado()

    @classmethod
    def singleton(cls):
        if cls._instance is None:
            cls._instance = cls()

        return cls._instance
    

    def generar_mi_certificado(self):
        clave_privada_CA = ec.generate_private_key(ec.SECP256R1())
        clave_publica_CA = clave_privada_CA.public_key()

        # Ahora vamos creando el certificado del Root
        nombre = x509.Name([
            x509.NameAttribute(NameOID.COUNTRY_NAME, "ES"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Organizacion_Root"),
            x509.NameAttribute(NameOID.COMMON_NAME, self.nombre)

        ])
        ahora = datetime.datetime.now(datetime.timezone.utc)
        # El certificado expira en 10 años
        expira = ahora + datetime.timedelta(days=3650)

        # Se construye el certificado y se firma su propia pública

        certificado_firmado = ( x509.CertificateBuilder()
                        .subject_name(nombre)
                        .issuer_name(nombre)
                        .public_key(clave_publica_CA)
                        .serial_number(x509.random_serial_number())
                        .not_valid_before(ahora)
                        .not_valid_after(expira)
                        .add_extension(
                            x509.BasicConstraints(ca=True, path_length=None),
                            critical= True,
                            )
                        .add_extension(x509.KeyUsage(key_cert_sign=True, 
                                                    crl_sign= True,
                                                    digital_signature=False,
                                                    content_commitment=False,
                                                    key_encipherment=False,
                                                    data_encipherment=False,
                                                    key_agreement=False,
                                                    encipher_only=False,
                                                    decipher_only=False,),
                                                    critical=True)
                        .add_extension(x509.SubjectKeyIdentifier.from_public_key(clave_publica_CA),
                                    critical= False)
        ).sign(clave_privada_CA,hashes.SHA256())

        # El CA va a tener que guardar su privada en su carpeta personal
        # La carpeta CA se asume que es privada y solamente la tiene él en su dispositivo
        CA_PATH_DIR.mkdir(parents=True,exist_ok=True)
        clave_privada_CA_bytes = clave_privada_CA.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.BestAvailableEncryption(self.pin.encode("utf-8"))
            )
        CA_PRIV_PATH.write_bytes(clave_privada_CA_bytes)

        # Una vez que la privada está guardada, la almacenamos en la bbdd
        try:
            certificado_firmado_bytes = certificado_firmado.public_bytes(
                encoding=serialization.Encoding.PEM,
            )
            ca_root_creado = CA(certificado_publico=certificado_firmado_bytes, nombre=self.nombre)
            db.session.add(ca_root_creado)
            db.session.commit()

            # También lo guardamos en el directorio asociado
            CA_PUB_PATH.write_bytes(certificado_firmado_bytes)


        except Exception:
            return (False, "Hubo un error durante la creación de la CA")
        return (True, "CA_root creado")

    def obtener_privada_CA(self):
        clave_privada_bytes = self.priv_path.read_bytes()
        return serialization.load_pem_private_key(clave_privada_bytes, password=self.pin.encode("utf-8"))
        
    def obtener_certificado_CA(self):
        # Obtenemos el certificado pública de la CA desde la BBDD
        query = sa.select(CA.certificado_publico).where(CA.nombre==self.nombre)
        certificado_CA_bytes = db.session.scalar(query)
        if not certificado_CA_bytes:
            return None

        # Cargamos el certificado público
        cert_CA = x509.load_pem_x509_certificate(bytes(certificado_CA_bytes))
        return cert_CA


    def emitir_certificado(self, csr_pem, firma_a_ca=False):
        # Obtenemos el certificado privado para poder firmar las claves del individuo
        clave_priv = self.obtener_privada_CA()
        # Obtenemos el certificado de la CA para poder usarlo como referencia para crear el del individuo
        certificado_CA = self.obtener_certificado_CA()

        if not clave_priv or not certificado_CA:
            return (False, "No se pudo cargar la CA Root para generar el certificado del usuario")
        try:
            csr = x509.load_pem_x509_csr(csr_pem)
        except Exception:
            return (False, "El formato CSR es inválido")

        # Se verifica que el individuo es dueño de la clave privada asociada a la pública enviada
        if not csr.is_signature_valid:
            return(False, "La firma del CSR no es válida")

        # Asumimos una validez de 5 años para los usuarios y de 7 años para los SubCAs pero siempre
        # asegurándonos que la duración no supere la del CA que lo emitió

        ahora = datetime.datetime.now(datetime.timezone.utc)
        dias = 2555 if firma_a_ca else 1825
        expira = min(ahora + datetime.timedelta(days=dias), certificado_CA.not_valid_after_utc)

        if firma_a_ca:
            basic = x509.BasicConstraints(ca=True, path_length=0)   # puede firmar usuarios, no otras CAs
            uso = x509.KeyUsage(
                digital_signature=False, content_commitment=False,
                key_encipherment=False, data_encipherment=False,
                key_agreement=False, key_cert_sign=True, crl_sign=True,
                encipher_only=False, decipher_only=False)
        else:
            basic = x509.BasicConstraints(ca=False, path_length=None)
            uso = x509.KeyUsage(
                digital_signature=True, content_commitment=True,
                key_encipherment=False, data_encipherment=False,
                key_agreement=False, key_cert_sign=False, crl_sign=False,
                encipher_only=False, decipher_only=False)

        certificado= (x509.CertificateBuilder()
                            .subject_name(csr.subject)
                            .issuer_name(certificado_CA.subject)
                            .public_key(csr.public_key())
                            .serial_number(x509.random_serial_number())
                            .not_valid_after(expira)
                            .not_valid_before(ahora)
                            .add_extension( basic, critical= True)
                            .add_extension( uso, critical= True )
                            .add_extension(
                                x509.SubjectKeyIdentifier.from_public_key(csr.public_key()),
                                critical=False,
                            )
                            .add_extension(
                                x509.AuthorityKeyIdentifier.from_issuer_public_key(certificado_CA.public_key()),
                                critical=False,
                            )
        )

        # Se añade CLIENT_AUTH solamente si se va a emitir un certificado de usuario
        if not firma_a_ca:
            certificado = certificado.add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), critical= False)

        certificado_firmado = certificado.sign(clave_priv, hashes.SHA256())
        certificado_bytes = certificado_firmado.public_bytes(
            encoding=serialization.Encoding.PEM
        )

        return (True, certificado_bytes)

    def verificar_certificado(self, cert_usuario_pem):
        certificado_CA = self.obtener_certificado_CA()

        if not certificado_CA:
            return (False, "No se encontró el certificado de la CA Root")

        try:
            cert_usuario = x509.load_pem_x509_certificate(cert_usuario_pem)
        except Exception:
            return (False, "Hubo un problema con el certificado del usuario")

        # Buscamos la SubCA que emitió dicho certificado
        cert_subca = None
        pems = db.session.scalars(sa.select(CA.certificado_publico).where(CA.nombre.in_(NOMBRES_SUBCA))).all()

        for pem in pems:
            cert = x509.load_pem_x509_certificate(bytes(pem))
            if cert.subject == cert_usuario.issuer:
                cert_subca = cert
                break

        if cert_subca is None:
            return( False, "El emisor del certificado no es una SubCA de confianza")

        # Ahora comprobamos que el certificado del user no está caducado
        ahora = datetime.datetime.now(datetime.timezone.utc)
        for c in (cert_usuario, cert_subca, certificado_CA):
            if ahora < c.not_valid_before_utc or ahora > c.not_valid_after_utc:
                return (False, "El certificado está caducado o aún no es válido")

        try:
            # Compprueba que coincida la entidad de certificación revisando la firma matemática con la pública del CA
            cert_usuario.verify_directly_issued_by(cert_subca)
            cert_subca.verify_directly_issued_by(certificado_CA)
        except Exception:
            return (False, "Certificado inválido")

    # Comprobamos que Root y SubCA serán CAs pero que los usuarios no tengan un certificado de CA
        try:
            bc_usuario = cert_usuario.extensions.get_extension_for_class(x509.BasicConstraints).value
            bc_subca = cert_subca.extensions.get_extension_for_class(x509.BasicConstraints).value
            bc_root = certificado_CA.extensions.get_extension_for_class(x509.BasicConstraints).value
        except x509.ExtensionNotFound:
            return (False, "Faltan restricciones básicas en la cadena de certificados")

        if bc_usuario.ca or not bc_subca.ca or not bc_root.ca:
            return (False, "Restricciones de CA incorrectas en la cadena")

        return (True, "Certificado válido y auténtico")