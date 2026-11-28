from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.x509.oid import NameOID
from cryptography import x509
import sqlalchemy as sa
from app import db
from app.models import CA, Usuario
from crypto.CA_side.CA_root import CA_root, SUBCA_BASE_DIR, NOMBRES_SUBCA

# Ponemos la clave hardcodeada aquí, no es buena práctica pero fue sugerido en 
# clase para poder tener una inicialización automática
CLAVES_CIFRADO_SUBCA = {
    "SubCA 1": "2811",
    "SubCA 2": "2911",
}


# Clase para SubCas que hereda de la root CA
class SubCA(CA_root):
    _instancias = []

    def __init__(self, nombre):
        self.firma_publica = None
        self.nombre = nombre
        carpeta = nombre.replace(" ", "_")
        self.priv_path = SUBCA_BASE_DIR / carpeta / f"{carpeta}_priv.pem"
        self.pub_path = SUBCA_BASE_DIR / carpeta / f"{carpeta}_pub.pem"
        self.pin = CLAVES_CIFRADO_SUBCA[nombre]

        if not self.priv_path.exists():
            self.generar_mi_certificado()

    def generar_mi_certificado(self):
        # La SubCA genera su clave y pide a la Root que se la certifique con un CSR
        clave_privada = ec.generate_private_key(ec.SECP256R1())
        csr = (x509.CertificateSigningRequestBuilder()
            .subject_name(x509.Name([
                x509.NameAttribute(NameOID.COUNTRY_NAME, "ES"),
                x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Organizacion_SubCA"),
                x509.NameAttribute(NameOID.COMMON_NAME, self.nombre)
            ]))).sign(clave_privada, hashes.SHA256())

        ok, cert_bytes = CA_root.singleton().emitir_certificado(
            csr.public_bytes(serialization.Encoding.PEM), firma_a_ca=True)
        if not ok:
            raise RuntimeError(f"La Root no pudo certificar a {self.nombre}: {cert_bytes}")

        db.session.add(CA(certificado_publico=cert_bytes, nombre=self.nombre))
        db.session.commit()

        self.priv_path.parent.mkdir(parents=True, exist_ok=True)
        self.pub_path.write_bytes(cert_bytes)
        self.priv_path.write_bytes(clave_privada.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.BestAvailableEncryption(self.pin.encode("utf-8"))))
    @classmethod
    def singleton(cls):
        # Permite alternar entre las distintas SubCAs para que el usuario 0 sea firmado por la SubCA1 luego por la 2
        # y así sucesivamente
        if not cls._instancias:
            CA_root.singleton()
            cls._instancias = [cls(n) for n in NOMBRES_SUBCA]
        registrados = db.session.scalar(sa.select(sa.func.count(Usuario.id)))
        return cls._instancias[registrados % len(cls._instancias)]