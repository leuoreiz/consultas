/**
 * ============================================================
 *  BASE64 — Codificação e Decodificação implementadas do zero
 *  Sem uso de nenhuma biblioteca externa ou nativa (Buffer, etc.)
 * ============================================================
 *
 *  O que é Base64?
 *  ---------------
 *  Base64 é um esquema de codificação que converte dados binários
 *  (bytes) em um conjunto de 64 caracteres ASCII imprimíveis.
 *
 *  Por que 64? Porque usamos apenas os caracteres:
 *    A–Z (26), a–z (26), 0–9 (10), + e /  (2) = 64 no total
 *  Além do caractere '=' usado como padding (preenchimento).
 *
 *  Como funciona?
 *  --------------
 *  Cada caractere ASCII ocupa 8 bits (1 byte).
 *  O Base64 pega grupos de 3 bytes (24 bits) e os divide em
 *  4 grupos de 6 bits cada, mapeando cada grupo para um dos
 *  64 caracteres da tabela.
 *
 *  Exemplo visual:
 *    Texto   :  M        a        n
 *    Binário : 01001101  01100001  01101110
 *    Grupos 6: 010011 | 010110 | 000101 | 101110
 *    Índices :   19       22        5       46
 *    Base64  :   T        W        F       u   → "TWFu"
 */

// ─── TABELA BASE64 ────────────────────────────────────────────────────────────
// Os 64 caracteres válidos, indexados de 0 a 63.
// A posição de cada caractere nessa string é o seu valor em Base64.
const TABELA_BASE64 =
  "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

// Caractere de padding: usado para completar grupos incompletos
const PADDING = "=";


// ─── HELPERS UTF-8 ───────────────────────────────────────────────────────────
//
//  JavaScript representa strings internamente em UTF-16. Para suportar
//  qualquer caractere (acentos, emojis, ideogramas...) precisamos primeiro
//  converter a string para uma sequência de bytes UTF-8 antes de codificar,
//  e fazer o caminho inverso na decodificação.
//
//  UTF-8 usa de 1 a 4 bytes por caractere:
//    U+0000–U+007F    → 1 byte : 0xxxxxxx
//    U+0080–U+07FF    → 2 bytes: 110xxxxx 10xxxxxx
//    U+0800–U+FFFF    → 3 bytes: 1110xxxx 10xxxxxx 10xxxxxx
//    U+10000–U+10FFFF → 4 bytes: 11110xxx 10xxxxxx 10xxxxxx 10xxxxxx

/**
 * Converte uma string JavaScript para um array de bytes UTF-8.
 *
 * @param {string} texto
 * @returns {number[]} array de inteiros (0–255)
 */
function stringParaBytesUTF8(texto) {
  const bytes = [];

  for (let i = 0; i < texto.length; i++) {
    let codePoint = texto.charCodeAt(i);

    // Detecta pares substitutos (surrogates) do UTF-16 → emojis, etc.
    // Um par substituto é formado por um "high surrogate" (D800–DBFF)
    // seguido de um "low surrogate" (DC00–DFFF).
    if (codePoint >= 0xd800 && codePoint <= 0xdbff) {
      const high = codePoint;
      const low  = texto.charCodeAt(++i); // avança para o low surrogate
      // Fórmula padrão para reconstruir o code point real (acima de U+FFFF)
      codePoint = 0x10000 + ((high - 0xd800) << 10) + (low - 0xdc00);
    }

    // Codifica o code point em bytes UTF-8
    if (codePoint <= 0x7f) {
      // 1 byte: caracteres ASCII simples (0xxxxxxx)
      bytes.push(codePoint);
    } else if (codePoint <= 0x7ff) {
      // 2 bytes (110xxxxx 10xxxxxx)
      bytes.push(0xc0 | (codePoint >> 6));
      bytes.push(0x80 | (codePoint & 0x3f));
    } else if (codePoint <= 0xffff) {
      // 3 bytes (1110xxxx 10xxxxxx 10xxxxxx)
      bytes.push(0xe0 | (codePoint >> 12));
      bytes.push(0x80 | ((codePoint >> 6) & 0x3f));
      bytes.push(0x80 | (codePoint & 0x3f));
    } else {
      // 4 bytes (11110xxx 10xxxxxx 10xxxxxx 10xxxxxx)
      bytes.push(0xf0 | (codePoint >> 18));
      bytes.push(0x80 | ((codePoint >> 12) & 0x3f));
      bytes.push(0x80 | ((codePoint >> 6)  & 0x3f));
      bytes.push(0x80 | (codePoint & 0x3f));
    }
  }

  return bytes;
}

/**
 * Converte um array de bytes UTF-8 de volta para uma string JavaScript.
 *
 * @param {number[]} bytes
 * @returns {string}
 */
function bytesUTF8paraString(bytes) {
  let texto = "";
  let i = 0;

  while (i < bytes.length) {
    const b = bytes[i];
    let codePoint;

    if ((b & 0x80) === 0) {
      // 1 byte (0xxxxxxx) → ASCII
      codePoint = b;
      i += 1;
    } else if ((b & 0xe0) === 0xc0) {
      // 2 bytes (110xxxxx 10xxxxxx)
      codePoint = ((b & 0x1f) << 6) | (bytes[i + 1] & 0x3f);
      i += 2;
    } else if ((b & 0xf0) === 0xe0) {
      // 3 bytes (1110xxxx 10xxxxxx 10xxxxxx)
      codePoint = ((b & 0x0f) << 12)
                | ((bytes[i + 1] & 0x3f) << 6)
                |  (bytes[i + 2] & 0x3f);
      i += 3;
    } else {
      // 4 bytes (11110xxx 10xxxxxx 10xxxxxx 10xxxxxx)
      codePoint = ((b & 0x07) << 18)
                | ((bytes[i + 1] & 0x3f) << 12)
                | ((bytes[i + 2] & 0x3f) << 6)
                |  (bytes[i + 3] & 0x3f);
      i += 4;
    }

    // Para code points acima de U+FFFF, JavaScript usa pares substitutos
    if (codePoint > 0xffff) {
      codePoint -= 0x10000;
      texto += String.fromCharCode(
        0xd800 + (codePoint >> 10),   // high surrogate
        0xdc00 + (codePoint & 0x3ff)  // low surrogate
      );
    } else {
      texto += String.fromCharCode(codePoint);
    }
  }

  return texto;
}


// ─── FUNÇÃO: CODIFICAR (string → Base64) ─────────────────────────────────────

/**
 * Codifica uma string de texto (incluindo UTF-8 / emojis) para Base64.
 *
 * @param {string} texto - A string a ser codificada
 * @returns {string}     - A string codificada em Base64
 */
function codificarBase64(texto) {
  // Passo 1: converte a string para bytes UTF-8
  const bytes = stringParaBytesUTF8(texto);

  let resultado = "";

  // Percorremos os bytes de 3 em 3 (3 bytes = 24 bits)
  for (let i = 0; i < bytes.length; i += 3) {
    // Obtemos cada byte do grupo (0 se não existir)
    const byte1 = bytes[i];
    const byte2 = bytes[i + 1] !== undefined ? bytes[i + 1] : 0;
    const byte3 = bytes[i + 2] !== undefined ? bytes[i + 2] : 0;

    // Juntamos os 3 bytes em um único número de 24 bits
    // usando operações bit a bit:
    //   byte1 << 16  → coloca byte1 nos bits 23–16
    //   byte2 <<  8  → coloca byte2 nos bits 15–8
    //   byte3        → byte3 fica nos bits 7–0
    const bits24 = (byte1 << 16) | (byte2 << 8) | byte3;

    // Extraímos 4 índices de 6 bits cada, deslocando e aplicando máscara 0x3F
    // 0x3F em binário = 00111111 → mantém apenas os últimos 6 bits
    const indice1 = (bits24 >> 18) & 0x3f; // bits 23–18
    const indice2 = (bits24 >> 12) & 0x3f; // bits 17–12
    const indice3 = (bits24 >> 6)  & 0x3f; // bits 11–6
    const indice4 =  bits24        & 0x3f; // bits  5–0

    // Mapeamos os índices para os caracteres da tabela Base64
    resultado += TABELA_BASE64[indice1];
    resultado += TABELA_BASE64[indice2];

    // Para o 3º e 4º caracteres, precisamos verificar se o grupo
    // original tinha 1, 2 ou 3 bytes reais, e usar '=' nos ausentes:
    //   - 3 bytes reais → 4 caracteres Base64 normais
    //   - 2 bytes reais → 3 caracteres Base64 + 1 padding '='
    //   - 1 byte real   → 2 caracteres Base64 + 2 paddings '=='
    resultado += (i + 1 < bytes.length) ? TABELA_BASE64[indice3] : PADDING;
    resultado += (i + 2 < bytes.length) ? TABELA_BASE64[indice4] : PADDING;
  }

  return resultado;
}


// ─── FUNÇÃO: DECODIFICAR (Base64 → string) ───────────────────────────────────

/**
 * Decodifica uma string Base64 de volta para texto legível (suporta UTF-8).
 *
 * @param {string} base64 - A string codificada em Base64
 * @returns {string}      - O texto original decodificado
 */
function decodificarBase64(base64) {
  // Removemos os caracteres de padding '=' do final.
  // Eles só serviram para indicar o tamanho durante a codificação.
  const semPadding = base64.replace(/=+$/, "");

  // Array que acumula os bytes decodificados (ainda em UTF-8)
  const bytesDecodificados = [];

  // Percorremos a string Base64 de 4 em 4 caracteres
  for (let i = 0; i < semPadding.length; i += 4) {
    // Para cada caractere Base64, obtemos seu índice na tabela
    // (índice = valor numérico de 6 bits que ele representa)
    const idx1 = TABELA_BASE64.indexOf(semPadding[i]);
    const idx2 = TABELA_BASE64.indexOf(semPadding[i + 1]);
    // Se o caractere não existir no grupo, usamos 0
    const idx3 = semPadding[i + 2] !== undefined ? TABELA_BASE64.indexOf(semPadding[i + 2]) : 0;
    const idx4 = semPadding[i + 3] !== undefined ? TABELA_BASE64.indexOf(semPadding[i + 3]) : 0;

    // Reagrupamos os 4 índices de 6 bits em 24 bits novamente
    //   idx1 << 18 → bits 23–18
    //   idx2 << 12 → bits 17–12
    //   idx3 <<  6 → bits 11–6
    //   idx4       → bits  5–0
    const bits24 = (idx1 << 18) | (idx2 << 12) | (idx3 << 6) | idx4;

    // Extraímos os 3 bytes originais (8 bits cada)
    // 0xFF em binário = 11111111 → mantém apenas os últimos 8 bits
    const byte1 = (bits24 >> 16) & 0xff; // bits 23–16
    const byte2 = (bits24 >>  8) & 0xff; // bits 15–8
    const byte3 =  bits24        & 0xff; // bits  7–0

    // Acumulamos os bytes, respeitando quais existem de fato no grupo
    bytesDecodificados.push(byte1);
    if (i + 2 < semPadding.length) bytesDecodificados.push(byte2);
    if (i + 3 < semPadding.length) bytesDecodificados.push(byte3);
  }

  // Passo final: converte os bytes UTF-8 de volta para string JavaScript
  return bytesUTF8paraString(bytesDecodificados);
}


// ─── TESTES ───────────────────────────────────────────────────────────────────

console.log("=".repeat(55));
console.log(" TESTES DE CODIFICAÇÃO E DECODIFICAÇÃO BASE64");
console.log("=".repeat(55));

// Casos de teste: [texto original, Base64 esperado segundo o padrão RFC 4648]
const casos = [
  ["Man",                 "TWFu"],
  ["Hello, World!",       "SGVsbG8sIFdvcmxkIQ=="],
  ["Node.js do zero",     "Tm9kZS5qcyBkbyB6ZXJv"],
  ["1",                   "MQ=="],
  ["AB",                  "QUI="],
  ["Olá, mundo!",         "T2zDoSwgbXVuZG8h"],
  ["Base64 funciona! 🚀", "QmFzZTY0IGZ1bmNpb25hISDwn5qA"],
];

for (const [original, esperado] of casos) {
  const codificado   = codificarBase64(original);
  const decodificado = decodificarBase64(codificado);

  const statusEncode = codificado === esperado ? "✅" : "❌";
  const statusDecode = decodificado === original ? "✅" : "❌";

  console.log(`\nTexto original  : "${original}"`);
  console.log(`Codificado      : "${codificado}" ${statusEncode}`);
  console.log(`Esperado        : "${esperado}"`);
  console.log(`Decodificado    : "${decodificado}" ${statusDecode}`);
}

console.log("\n" + "=".repeat(55));