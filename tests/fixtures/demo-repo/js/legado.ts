import * as crypto from 'crypto';

export const md5 = (s: string) => crypto.createHash('md5').update(s).digest('hex');
export const des = (k: Buffer, iv: Buffer) => crypto.createCipheriv('des-ede3-cbc', k, iv);
