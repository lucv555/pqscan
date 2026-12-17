import hashlib

import jwt
from Crypto.Cipher import DES3
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes


def gerar_chaves():
    chave = rsa.generate_private_key(public_exponent=65537, key_size=1024)
    curva = ec.generate_private_key(ec.SECP256R1())
    return chave, curva


def senha_hash(senha: str) -> str:
    return hashlib.md5(senha.encode()).hexdigest()


def assinatura_antiga(dados: bytes):
    h = hashes.Hash(hashes.SHA1())
    h.update(dados)
    return h.finalize()


def cifra_legada(chave: bytes):
    return Cipher(algorithms.TripleDES(chave), modes.ECB())


def token(payload, chave_privada):
    return jwt.encode(payload, chave_privada, algorithm="RS256")


# hashlib.sha1(b"comentario nao conta")
