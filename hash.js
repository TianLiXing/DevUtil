/* DevUtil 哈希算法库
 * 纯 JS 实现，无 DOM 依赖，可在浏览器或 Node.js 中独立运行与测试。
 * 浏览器端挂载到 window（供 index.html 直接调用），Node 端通过 module.exports 导出。
 */
(function (root, factory) {
  if (typeof module === 'object' && module.exports) {
    module.exports = factory();
  } else {
    var api = factory();
    for (var k in api) root[k] = api[k];
  }
})(typeof self !== 'undefined' ? self : this, function () {
  'use strict';

  /* ---------- MD5 ---------- */
  function md5Bytes(input) {
    const len = input.length;
    const padded = new Uint8Array(Math.ceil((len + 9) / 64) * 64);
    padded.set(input);
    padded[len] = 0x80;
    const bitLen = len * 8;
    const bitLenHi = Math.floor(bitLen / 4294967296);
    const bitLenLo = bitLen >>> 0;
    padded[padded.length - 8] = bitLenLo & 0xff;
    padded[padded.length - 7] = (bitLenLo >>> 8) & 0xff;
    padded[padded.length - 6] = (bitLenLo >>> 16) & 0xff;
    padded[padded.length - 5] = (bitLenLo >>> 24) & 0xff;
    padded[padded.length - 4] = bitLenHi & 0xff;
    padded[padded.length - 3] = (bitLenHi >>> 8) & 0xff;
    padded[padded.length - 2] = (bitLenHi >>> 16) & 0xff;
    padded[padded.length - 1] = (bitLenHi >>> 24) & 0xff;
    let a = 0x67452301, b = 0xefcdab89, c = 0x98badcfe, d = 0x10325476;
    const K = [
      0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613, 0xfd469501,
      0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193, 0xa679438e, 0x49b40821,
      0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d, 0x02441453, 0xd8a1e681, 0xe7d3fbc8,
      0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed, 0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a,
      0xfffa3942, 0x8771f681, 0x6d9d6122, 0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70,
      0x289b7ec6, 0xeaa127fa, 0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665,
      0xf4292244, 0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
      0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb, 0xeb86d391
    ];
    const S = [
      7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
      5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20,
      4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
      6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21
    ];
    function rol(x, c) { return (x << c) | (x >>> (32 - c)); }
    function hex32(v) {
      let s = '';
      for (let n = 0; n < 4; n++) s += ((v >>> (n * 8)) & 0xff).toString(16).padStart(2, '0');
      return s;
    }
    for (let i = 0; i < padded.length; i += 64) {
      const M = new Array(16);
      for (let j = 0; j < 16; j++) {
        M[j] = padded[i + j * 4] | (padded[i + j * 4 + 1] << 8) | (padded[i + j * 4 + 2] << 16) | (padded[i + j * 4 + 3] << 24);
      }
      let A = a, B = b, C = c, D = d;
      for (let k = 0; k < 64; k++) {
        let F, g;
        if (k < 16) { F = (B & C) | (~B & D); g = k; }
        else if (k < 32) { F = (D & B) | (~D & C); g = (5 * k + 1) % 16; }
        else if (k < 48) { F = B ^ C ^ D; g = (3 * k + 5) % 16; }
        else { F = C ^ (B | ~D); g = (7 * k) % 16; }
        F = (F + A + K[k] + M[g]) | 0;
        A = D; D = C; C = B;
        B = (B + rol(F, S[k])) | 0;
      }
      a = (a + A) | 0; b = (b + B) | 0; c = (c + C) | 0; d = (d + D) | 0;
    }
    return hex32(a) + hex32(b) + hex32(c) + hex32(d);
  }

  /* ---------- SHA-256 ---------- */
  function sha256Bytes(input) {
    const len = input.length;
    const padded = new Uint8Array(Math.ceil((len + 9) / 64) * 64);
    padded.set(input);
    padded[len] = 0x80;
    const bitLenHi = Math.floor((len * 8) / 4294967296);
    const bitLenLo = (len * 8) >>> 0;
    padded[padded.length - 8] = (bitLenHi >>> 24) & 0xff;
    padded[padded.length - 7] = (bitLenHi >>> 16) & 0xff;
    padded[padded.length - 6] = (bitLenHi >>> 8) & 0xff;
    padded[padded.length - 5] = bitLenHi & 0xff;
    padded[padded.length - 4] = (bitLenLo >>> 24) & 0xff;
    padded[padded.length - 3] = (bitLenLo >>> 16) & 0xff;
    padded[padded.length - 2] = (bitLenLo >>> 8) & 0xff;
    padded[padded.length - 1] = bitLenLo & 0xff;
    const K = [
      0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
      0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
      0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
      0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
      0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
      0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
      0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
      0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
    ];
    const H = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];
    function rotr(x, n) { return (x >>> n) | (x << (32 - n)); }
    function hex32(v) {
      let s = '';
      for (let n = 3; n >= 0; n--) s += ((v >>> (n * 8)) & 0xff).toString(16).padStart(2, '0');
      return s;
    }
    for (let i = 0; i < padded.length; i += 64) {
      const w = new Array(64);
      for (let j = 0; j < 16; j++) {
        w[j] = (padded[i + j * 4] << 24) | (padded[i + j * 4 + 1] << 16) | (padded[i + j * 4 + 2] << 8) | padded[i + j * 4 + 3];
      }
      for (let j = 16; j < 64; j++) {
        const s0 = rotr(w[j - 15], 7) ^ rotr(w[j - 15], 18) ^ (w[j - 15] >>> 3);
        const s1 = rotr(w[j - 2], 17) ^ rotr(w[j - 2], 19) ^ (w[j - 2] >>> 10);
        w[j] = (w[j - 16] + s0 + w[j - 7] + s1) | 0;
      }
      let a = H[0], b = H[1], c = H[2], d = H[3], e = H[4], f = H[5], g = H[6], h = H[7];
      for (let j = 0; j < 64; j++) {
        const S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
        const ch = (e & f) ^ (~e & g);
        const t1 = (h + S1 + ch + K[j] + w[j]) | 0;
        const S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
        const maj = (a & b) ^ (a & c) ^ (b & c);
        const t2 = (S0 + maj) | 0;
        h = g; g = f; f = e; e = (d + t1) | 0;
        d = c; c = b; b = a; a = (t1 + t2) | 0;
      }
      H[0] = (H[0] + a) | 0; H[1] = (H[1] + b) | 0; H[2] = (H[2] + c) | 0; H[3] = (H[3] + d) | 0;
      H[4] = (H[4] + e) | 0; H[5] = (H[5] + f) | 0; H[6] = (H[6] + g) | 0; H[7] = (H[7] + h) | 0;
    }
    return H.map(hex32).join('');
  }

  /* ---------- SHA-1 ---------- */
  function sha1Bytes(input) {
    const len = input.length;
    const padded = new Uint8Array(Math.ceil((len + 9) / 64) * 64);
    padded.set(input);
    padded[len] = 0x80;
    const bitLen = len * 8;
    const bitLenHi = Math.floor(bitLen / 4294967296);
    const bitLenLo = bitLen >>> 0;
    padded[padded.length - 8] = (bitLenHi >>> 24) & 0xff;
    padded[padded.length - 7] = (bitLenHi >>> 16) & 0xff;
    padded[padded.length - 6] = (bitLenHi >>> 8) & 0xff;
    padded[padded.length - 5] = bitLenHi & 0xff;
    padded[padded.length - 4] = (bitLenLo >>> 24) & 0xff;
    padded[padded.length - 3] = (bitLenLo >>> 16) & 0xff;
    padded[padded.length - 2] = (bitLenLo >>> 8) & 0xff;
    padded[padded.length - 1] = bitLenLo & 0xff;
    let h0 = 0x67452301, h1 = 0xEFCDAB89, h2 = 0x98BADCFE, h3 = 0x10325476, h4 = 0xC3D2E1F0;
    function rol(x, c) { return (x << c) | (x >>> (32 - c)); }
    function hex32(v) {
      let s = '';
      for (let n = 3; n >= 0; n--) s += ((v >>> (n * 8)) & 0xff).toString(16).padStart(2, '0');
      return s;
    }
    for (let i = 0; i < padded.length; i += 64) {
      const w = new Array(80);
      for (let j = 0; j < 16; j++) {
        w[j] = (padded[i + j * 4] << 24) | (padded[i + j * 4 + 1] << 16) | (padded[i + j * 4 + 2] << 8) | padded[i + j * 4 + 3];
      }
      for (let j = 16; j < 80; j++) w[j] = rol(w[j - 3] ^ w[j - 8] ^ w[j - 14] ^ w[j - 16], 1);
      let a = h0, b = h1, c = h2, d = h3, e = h4;
      for (let j = 0; j < 80; j++) {
        let f, k;
        if (j < 20) { f = (b & c) | (~b & d); k = 0x5A827999; }
        else if (j < 40) { f = b ^ c ^ d; k = 0x6ED9EBA1; }
        else if (j < 60) { f = (b & c) | (b & d) | (c & d); k = 0x8F1BBCDC; }
        else { f = b ^ c ^ d; k = 0xCA62C1D6; }
        const temp = (rol(a, 5) + f + e + k + w[j]) | 0;
        e = d; d = c; c = rol(b, 30); b = a; a = temp;
      }
      h0 = (h0 + a) | 0; h1 = (h1 + b) | 0; h2 = (h2 + c) | 0; h3 = (h3 + d) | 0; h4 = (h4 + e) | 0;
    }
    return hex32(h0) + hex32(h1) + hex32(h2) + hex32(h3) + hex32(h4);
  }

  /* ---------- SHA-512 / SHA-384 ---------- */
  function sha512Bytes(input, is384) {
    const MASK = (1n << 64n) - 1n;
    const len = input.length;
    const padded = new Uint8Array(Math.ceil((len + 17) / 128) * 128);
    padded.set(input);
    padded[len] = 0x80;
    const bitLen = BigInt(len) * 8n;
    for (let i = 0; i < 16; i++) {
      padded[padded.length - 16 + i] = Number((bitLen >> BigInt(120 - i * 8)) & 0xffn);
    }
    const K = [
      0x428a2f98d728ae22n, 0x7137449123ef65cdn, 0xb5c0fbcfec4d3b2fn, 0xe9b5dba58189dbbcn,
      0x3956c25bf348b538n, 0x59f111f1b605d019n, 0x923f82a4af194f9bn, 0xab1c5ed5da6d8118n,
      0xd807aa98a3030242n, 0x12835b0145706fben, 0x243185be4ee4b28cn, 0x550c7dc3d5ffb4e2n,
      0x72be5d74f27b896fn, 0x80deb1fe3b1696b1n, 0x9bdc06a725c71235n, 0xc19bf174cf692694n,
      0xe49b69c19ef14ad2n, 0xefbe4786384f25e3n, 0x0fc19dc68b8cd5b5n, 0x240ca1cc77ac9c65n,
      0x2de92c6f592b0275n, 0x4a7484aa6ea6e483n, 0x5cb0a9dcbd41fbd4n, 0x76f988da831153b5n,
      0x983e5152ee66dfabn, 0xa831c66d2db43210n, 0xb00327c898fb213fn, 0xbf597fc7beef0ee4n,
      0xc6e00bf33da88fc2n, 0xd5a79147930aa725n, 0x06ca6351e003826fn, 0x142929670a0e6e70n,
      0x27b70a8546d22ffcn, 0x2e1b21385c26c926n, 0x4d2c6dfc5ac42aedn, 0x53380d139d95b3dfn,
      0x650a73548baf63den, 0x766a0abb3c77b2a8n, 0x81c2c92e47edaee6n, 0x92722c851482353bn,
      0xa2bfe8a14cf10364n, 0xa81a664bbc423001n, 0xc24b8b70d0f89791n, 0xc76c51a30654be30n,
      0xd192e819d6ef5218n, 0xd69906245565a910n, 0xf40e35855771202an, 0x106aa07032bbd1b8n,
      0x19a4c116b8d2d0c8n, 0x1e376c085141ab53n, 0x2748774cdf8eeb99n, 0x34b0bcb5e19b48a8n,
      0x391c0cb3c5c95a63n, 0x4ed8aa4ae3418acbn, 0x5b9cca4f7763e373n, 0x682e6ff3d6b2b8a3n,
      0x748f82ee5defb2fcn, 0x78a5636f43172f60n, 0x84c87814a1f0ab72n, 0x8cc702081a6439ecn,
      0x90befffa23631e28n, 0xa4506cebde82bde9n, 0xbef9a3f7b2c67915n, 0xc67178f2e372532bn,
      0xca273eceea26619cn, 0xd186b8c721c0c207n, 0xeada7dd6cde0eb1en, 0xf57d4f7fee6ed178n,
      0x06f067aa72176fban, 0x0a637dc5a2c898a6n, 0x113f9804bef90daen, 0x1b710b35131c471bn,
      0x28db77f523047d84n, 0x32caab7b40c72493n, 0x3c9ebe0a15c9bebcn, 0x431d67c49c100d4cn,
      0x4cc5d4becb3e42b6n, 0x597f299cfc657e2an, 0x5fcb6fab3ad6faecn, 0x6c44198c4a475817n
    ];
    let H;
    if (is384) {
      H = [0xcbbb9d5dc1059ed8n, 0x629a292a367cd507n, 0x9159015a3070dd17n, 0x152fecd8f70e5939n,
           0x67332667ffc00b31n, 0x8eb44a8768581511n, 0xdb0c2e0d64f98fa7n, 0x47b5481dbefa4fa4n];
    } else {
      H = [0x6a09e667f3bcc908n, 0xbb67ae8584caa73bn, 0x3c6ef372fe94f82bn, 0xa54ff53a5f1d36f1n,
           0x510e527fade682d1n, 0x9b05688c2b3e6c1fn, 0x1f83d9abfb41bd6bn, 0x5be0cd19137e2179n];
    }
    function rotr(x, n) { return ((x >> BigInt(n)) | (x << BigInt(64 - n))) & MASK; }
    function hex64(v) { return v.toString(16).padStart(16, '0'); }
    for (let i = 0; i < padded.length; i += 128) {
      const w = new Array(80);
      for (let j = 0; j < 16; j++) {
        let v = 0n;
        for (let k = 0; k < 8; k++) v = (v << 8n) | BigInt(padded[i + j * 8 + k]);
        w[j] = v;
      }
      for (let j = 16; j < 80; j++) {
        const s0 = rotr(w[j - 15], 1) ^ rotr(w[j - 15], 8) ^ (w[j - 15] >> 7n);
        const s1 = rotr(w[j - 2], 19) ^ rotr(w[j - 2], 61) ^ (w[j - 2] >> 6n);
        w[j] = (w[j - 16] + s0 + w[j - 7] + s1) & MASK;
      }
      let a = H[0], b = H[1], c = H[2], d = H[3], e = H[4], f = H[5], g = H[6], h = H[7];
      for (let j = 0; j < 80; j++) {
        const S1 = rotr(e, 14) ^ rotr(e, 18) ^ rotr(e, 41);
        const ch = (e & f) ^ ((MASK ^ e) & g);
        const t1 = (h + S1 + ch + K[j] + w[j]) & MASK;
        const S0 = rotr(a, 28) ^ rotr(a, 34) ^ rotr(a, 39);
        const maj = (a & b) ^ (a & c) ^ (b & c);
        const t2 = (S0 + maj) & MASK;
        h = g; g = f; f = e; e = (d + t1) & MASK;
        d = c; c = b; b = a; a = (t1 + t2) & MASK;
      }
      H[0] = (H[0] + a) & MASK; H[1] = (H[1] + b) & MASK; H[2] = (H[2] + c) & MASK; H[3] = (H[3] + d) & MASK;
      H[4] = (H[4] + e) & MASK; H[5] = (H[5] + f) & MASK; H[6] = (H[6] + g) & MASK; H[7] = (H[7] + h) & MASK;
    }
    const n = is384 ? 6 : 8;
    let out = '';
    for (let i = 0; i < n; i++) out += hex64(H[i]);
    return out;
  }

  /* ---------- CRC-32 ---------- */
  let CRC32_TABLE = null;
  function crc32Bytes(input) {
    if (!CRC32_TABLE) {
      CRC32_TABLE = new Uint32Array(256);
      for (let i = 0; i < 256; i++) {
        let c = i;
        for (let k = 0; k < 8; k++) c = (c & 1) ? (0xEDB88320 ^ (c >>> 1)) : (c >>> 1);
        CRC32_TABLE[i] = c >>> 0;
      }
    }
    let crc = 0xFFFFFFFF;
    for (let i = 0; i < input.length; i++) crc = (crc >>> 8) ^ CRC32_TABLE[(crc ^ input[i]) & 0xff];
    return ((crc ^ 0xFFFFFFFF) >>> 0).toString(16).padStart(8, '0');
  }

  /* ---------- HMAC 辅助 ---------- */
  function hexToBytes(hex) {
    const bytes = new Uint8Array(hex.length / 2);
    for (let i = 0; i < bytes.length; i++) bytes[i] = parseInt(hex.substr(i * 2, 2), 16);
    return bytes;
  }
  function concatBytes(a, b) {
    const out = new Uint8Array(a.length + b.length);
    out.set(a); out.set(b, a.length);
    return out;
  }
  function bytesToB64(bytes) {
    let bin = '';
    for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
    return btoa(bin);
  }
  // hasher 接收 Uint8Array 返回 hex 字符串
  function hmac(hasher, blockSize, keyBytes, msgBytes) {
    let k = keyBytes;
    if (k.length > blockSize) k = hexToBytes(hasher(k));
    const kp = new Uint8Array(blockSize);
    kp.set(k);
    const ipad = new Uint8Array(blockSize);
    const opad = new Uint8Array(blockSize);
    for (let i = 0; i < blockSize; i++) {
      ipad[i] = kp[i] ^ 0x36;
      opad[i] = kp[i] ^ 0x5c;
    }
    const inner = hexToBytes(hasher(concatBytes(ipad, msgBytes)));
    return hasher(concatBytes(opad, inner));
  }

  return { md5Bytes: md5Bytes, sha1Bytes: sha1Bytes, sha256Bytes: sha256Bytes, sha512Bytes: sha512Bytes, crc32Bytes: crc32Bytes, hexToBytes: hexToBytes, concatBytes: concatBytes, bytesToB64: bytesToB64, hmac: hmac };
});
