const crypto = require('crypto');
const jwt = require('jsonwebtoken');

const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
const ecPair = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });

function hashSenha(s) {
  return crypto.createHash('sha1').update(s).digest('hex');
}

function cifrar(chave, iv, texto) {
  const c = crypto.createCipheriv('aes-128-ecb', chave, null);
  return c.update(texto);
}

function token(p) {
  return jwt.sign(p, privateKey, { algorithm: 'ES256' });
}

module.exports = { hashSenha, cifrar, token, publicKey, ecPair };
