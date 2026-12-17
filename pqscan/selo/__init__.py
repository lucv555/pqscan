"""Selo pós-quântico de documentos: assinatura híbrida ML-DSA-65 (FIPS 204) + Ed25519."""
from .core import (CONTEXTO, FORMATO, ChavePrivada, Resultado, SeloInvalido, assinar, canonico, gerar_chave,
                   ler_chave_privada, ler_chave_publica, verificar)

__all__ = ["CONTEXTO", "FORMATO", "ChavePrivada", "Resultado", "SeloInvalido", "assinar", "canonico",
           "gerar_chave", "ler_chave_privada", "ler_chave_publica", "verificar"]
