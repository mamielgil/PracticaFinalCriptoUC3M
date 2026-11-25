from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import serialization,hashes
from pathlib import Path
from cryptography.x509.oid import NameOID, ExtendedKeyUsageOID
from cryptography import x509
import datetime
from app import BASE_DIR, db
from app.models import CA
import sqlalchemy as sa

# Esta parte es la que crea la CA_Root
CA_PATH_DIR = Path(BASE_DIR) / 'CA_data' / 'CA_root'
CA_PRIV_PATH = CA_PATH_DIR/ 'CA_root_priv.pem'
CA_PUB_PATH = CA_PATH_DIR / 'CA_root_pub.pem'

class CA_root:
    _instance = None
    def __init__(self):

        self.firma_publica = None
        self.nombre = "Root CA"

    # Cuando se crea la instancia es cuando se crea su certificado si no existe aún
        if not CA_PRIV_PATH.exists():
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
                encryption_algorithm=serialization.NoEncryption()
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
        clave_privada_bytes = CA_PRIV_PATH.read_bytes()
        return serialization.load_pem_private_key(clave_privada_bytes, password=None)
        
    def obtener_certificado_CA(self):
        # Obtenemos el certificado pública de la CA desde la BBDD
        query = sa.select(CA.certificado_publico).where(CA.nombre==self.nombre)
        certificado_CA_bytes = db.session.scalar(query)
        if not certificado_CA_bytes:
            return None

        # Cargamos el certificado público
        cert_CA = x509.load_pem_x509_certificate(certificado_CA_bytes)
        return cert_CA


    def emitir_certificado(self, csr_pem):
        # Obtenemos el certificado privado para poder firmar las claves del usuario que se registra
        clave_priv = self.obtener_privada_CA()
        # Obtenemos el certificado de la CA para poder usarlo como referencia para crear el del usuario
        certificado_CA = self.obtener_certificado_CA()

        if not clave_priv or not certificado_CA:
            return (False, "No se pudo cargar la CA Root para generar el certificado del usuario")
        try:
            csr = x509.load_pem_x509_csr(csr_pem)
        except Exception:
            return (False, "El formato CSR es inválido")

        # Se verifica que el usuario es dueño de la clave privada asociada a la pública enviada
        if not csr.is_signature_valid:
            return(False, "La firma del CSR no es válida")

        #Asumimos una validez de 5 años
        ahora = datetime.datetime.now(datetime.timezone.utc)
        expira = ahora + datetime.timedelta(days=1825)

        certificado_usuario= (x509.CertificateBuilder()
                            .subject_name(csr.subject)
                            .issuer_name(certificado_CA.subject)
                            .public_key(csr.public_key())
                            .serial_number(x509.random_serial_number())
                            .not_valid_after(expira)
                            .not_valid_before(ahora)
                            .add_extension(
                                x509.BasicConstraints(ca=False,path_length=None),
                                critical= True
                            )
                            .add_extension(
                            x509.KeyUsage(
                                digital_signature=True,
                                content_commitment=True,
                                key_encipherment=False,
                                data_encipherment=False,
                                key_agreement=False,
                                key_cert_sign=False,
                                crl_sign=False,
                                encipher_only=False,
                                decipher_only=False,
                            ),critical=True,
                            )
                            .add_extension(
                                x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]),
                                critical=False,
                            )
                            .add_extension(
                                x509.SubjectKeyIdentifier.from_public_key(csr.public_key()),
                                critical=False,
                            )
                            .add_extension(
                                x509.AuthorityKeyIdentifier.from_issuer_public_key(certificado_CA.public_key()),
                                critical=False,
                            )
        ).sign(clave_priv, hashes.SHA256())

        certificado_usuario_bytes = certificado_usuario.public_bytes(
            encoding=serialization.Encoding.PEM
        )

        return (True, certificado_usuario_bytes)

    def verificar_certificado(self, cert_usuario_pem):
        certificado_CA = self.obtener_certificado_CA()

        if not certificado_CA:
            return (False, "No se encontró el certificado de la CA Root")

        try:
            cert_usuario = x509.load_pem_x509_certificate(cert_usuario_pem)
        except Exception:
            return (False, "Hubo un problema con el certificado del usuario")

        if cert_usuario.issuer != certificado_CA.subject:
            return (False, "El emisor del certificado no coincide con esta CA")

        # Ahora comprobamos que el certificado del user no está caducado
        ahora = datetime.datetime.now(datetime.timezone.utc)
        if ahora < cert_usuario.not_valid_before_utc or ahora > cert_usuario.not_valid_after_utc:
            return (False, "El certificado está caducado o aún no es válido")

        try:
            # Compprueba que coincida la entidad de certificación revisando la firma matemática con la pública del CA
            cert_usuario.verify_directly_issued_by(certificado_CA)
        except Exception:
            return (False, "Certificado inválido")

        return (True, "Certificado válido y auténtico")