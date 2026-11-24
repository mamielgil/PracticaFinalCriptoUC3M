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

class CA_root:
    def __init__(self):
        self.firma_publica = None
        self.nombre = "Root CA"
    # Cuando se crea la instancia es cuando se crea su certificado
        self.generar_mi_certificado()
    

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
            return (False, "Hubo un error durante la emisión del certificado")

        # Cargamos el certificado público
        cert_CA = x509.load_pem_x509_certificate(certificado_CA_bytes)
        return cert_CA


    def emitir_certificado(self, nombre_usuario, clave_pub_usuario):
        # Obtenemos el certificado privado para poder firmar las claves del usuario que se registra
        clave_priv = self.obtener_privada_CA()
        # Obtenemos el certificado de la CA para poder usarlo como referencia para crear el del usuario
        certificado_CA = self.obtener_certificado_CA()

        if not clave_priv or not certificado_CA:
            return (False, "No se pudo cargar la CA Root para generar el certificado del usuario")
        # Ahora construimos el certificado del usuario
        subject_usuario = x509.Name([
            x509.NameAttribute(NameOID.COUNTRY_NAME, "ES"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "UC3M-Alumni"),
            x509.NameAttribute(NameOID.COMMON_NAME, nombre_usuario)
        ])

        #Asumimos una validez de 5 años
        ahora = datetime.datetime.now(datetime.timezone.utc)
        expira = ahora + datetime.timedelta(days=1825)

        certificado_usuario= (x509.CertificateBuilder()
                            .subject_name(subject_usuario)
                            .issuer_name(certificado_CA.subject)
                            .public_key(clave_pub_usuario)
                            .serial_number(x509.random_serial_number())
                            .not_valid_after(expira)
                            .not_valid_before(ahora)
                            .add_extension(
                                x509.BasicConstraints(ca=False,path_length=None),
                                critical= True
                            )
                            .add_extension(
                                x509.KeyUsage(
                                    digital_signature=True, content_commitment=True, key_encipherment=False, data_encipherment=False,
                                    key_agreement=False, key_cert_sign=False, crl_sign=False, encipher_only=False, decipher_only=False,
                                ),
                                critical = True
                            )
                            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]).oid,
                                        critical=False
                            )
                            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(certificado_CA.public_key()),
                                        critical= False
                            )
                            
        ).sign(clave_priv, hashes.SHA256())

        certificado_usuario_bytes = certificado_usuario.public_bytes(
            encoding=serialization.Encoding.PEM
        )

        return (True, certificado_usuario_bytes)