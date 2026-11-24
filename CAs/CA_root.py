from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import serialization,hashes
from pathlib import Path
from cryptography.x509.oid import NameOID
from cryptography import x509
import datetime

class CA_root:
    def __init__(self, id):
        self.firma_publica = None
        self.nombre = "Root CA" + str(id)
    

    def generar_propios_certificados(self):
        clave_privada_CA = ec.generate_private_key(ec.SECP256R1())
        clave_publica_CA = clave_privada_CA.public_key()

        # Ahora vamos creando el certificado del Root
        nombre = x509.Name([
            x509.NameAttribute(NameOID.COUNTRY_NAME, "ES"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Organizacion_Root"),
            x509.NameAttribute(NameOID.COMMON_NAME, self.nombre)

        ])
        ahora = datetime.datetime.now(datetime.now.utc)
        # El certificado expira en 10 años
        expira = ahora + datetime.timedelta(days=3650)

        # Se construye el certificado y se firma su propia pública

        certificado =( x509.CertificateBuilder()
                        .subject_name(nombre)
                        .issuer_name(nombre)
                        .public_key(clave_publica_CA)
                        .serial_number(x509.random_serial_number())
                        .not_valid_before(ahora)
                        .not_valid_after(expira)
                        .add_extension(
                            x509.BasicConstraints(ca=True, path_length=None),
                            critical= True
                        )

        )
        # Se firma su certificado("clave pública") con su privada
        certificado_firmado = certificado.sign(clave_privada_CA,hashes.SHA3_256())

        # El CA va a tener que guardar su privada en su carpeta personal, 
