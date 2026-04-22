/**
 * ============================================================
 *  IMPLEMENTAÇÃO DO AES (Advanced Encryption Standard)
 *  AES-128 — chave de 128 bits (16 bytes)
 *
 *  Modo de operação : CBC (Cipher Block Chaining)
 *  Padding          : PKCS#7
 *  KDF              : PBKDF2-SHA256 (deriva a chave a partir de uma senha)
 *
 *  SEM DEPENDÊNCIAS EXTERNAS — apenas módulo nativo "crypto"
 *  do Node.js (usado EXCLUSIVAMENTE para PBKDF2 e geração de IV).
 *
 *  Toda a lógica AES (SubBytes, ShiftRows, MixColumns, AddRoundKey)
 *  está implementada manualmente abaixo para fins didáticos.
 * ============================================================
 *
 *  COMO FUNCIONA O AES (resumo para a prova)
 *  ------------------------------------------
 *  1. A mensagem é dividida em blocos de 128 bits (16 bytes).
 *  2. Cada bloco passa por N rodadas de transformações:
 *       SubBytes   → substitui bytes pela S-Box (não-linearidade)
 *       ShiftRows  → rotaciona linhas da matriz de estado
 *       MixColumns → mistura colunas (difusão)
 *       AddRoundKey → XOR com a subchave da rodada
 *  3. A chave original gera 11 subchaves (Key Schedule).
 *  4. No modo CBC, cada bloco de cifra é XORado com o bloco
 *     anterior antes de ser cifrado (encadeamento).
 * ============================================================
 */

'use strict';

// ─── Importações nativas (APENAS para utilitários de baixo nível) ────────────
const crypto = require('crypto'); // usado só para pbkdf2Sync e randomBytes

// ═══════════════════════════════════════════════════════════════════════════════
//  CONSTANTES DO AES
// ═══════════════════════════════════════════════════════════════════════════════

/**
 * S-Box (Substitution Box)
 * Tabela de 256 entradas usada em SubBytes.
 * Cada byte do estado é substituído pelo valor na posição correspondente.
 * É construída via inversão no GF(2^8) + transformação afim — aqui está
 * pré-calculada por legibilidade.
 */
const SBOX = [
  0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
  0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
  0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
  0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
  0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
  0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
  0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
  0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
  0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
  0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
  0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
  0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
  0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
  0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
  0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
  0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16,
];

/**
 * S-Box inversa (INVERSE S-Box)
 * Usada em InvSubBytes durante a decifragem.
 * É a tabela inversa da SBOX: SBOX_INV[SBOX[x]] === x
 */
const SBOX_INV = new Uint8Array(256);
for (let i = 0; i < 256; i++) SBOX_INV[SBOX[i]] = i;

/**
 * Constantes de rodada (Round Constants — RCON)
 * Usadas no Key Schedule para evitar simetria nas subchaves.
 * São potências de 2 no campo de Galois GF(2^8): [2^0, 2^1, 2^2, ...]
 */
const RCON = [
  0x01,0x02,0x04,0x08,0x10,0x20,0x40,0x80,0x1b,0x36,
];

// ═══════════════════════════════════════════════════════════════════════════════
//  OPERAÇÕES NO CAMPO DE GALOIS GF(2^8)
// ═══════════════════════════════════════════════════════════════════════════════

/**
 * gmul — Multiplicação no Campo de Galois GF(2^8)
 * Polinômio irredutível: x^8 + x^4 + x^3 + x + 1  (0x11b)
 *
 * Algoritmo "Russian Peasant Multiplication":
 *   - Dobra `b` (shift left) e reduz pelo polinômio se necessário.
 *   - Acumula em `p` quando o bit menos significativo de `a` é 1.
 *
 * @param {number} a - primeiro fator (byte)
 * @param {number} b - segundo fator (byte)
 * @returns {number} produto em GF(2^8)
 */
function gmul(a, b) {
  let p = 0;
  for (let i = 0; i < 8; i++) {
    if (b & 1) p ^= a;          // se bit 0 de b é 1, soma (XOR) a em p
    const hiBit = a & 0x80;     // guarda o bit mais alto de a
    a = (a << 1) & 0xff;        // dobra a (mod 256)
    if (hiBit) a ^= 0x1b;       // reduz pelo polinômio (x^8 = x^4+x^3+x+1)
    b >>= 1;                    // próximo bit de b
  }
  return p;
}

// ═══════════════════════════════════════════════════════════════════════════════
//  REPRESENTAÇÃO DO ESTADO
// ═══════════════════════════════════════════════════════════════════════════════

/**
 * O "estado" do AES é uma matriz 4×4 de bytes.
 * Internamente representamos como um Uint8Array de 16 bytes.
 *
 * Layout (coluna-major, como no padrão AES):
 *   índice = col * 4 + row
 *
 *   Col:  0    1    2    3
 *   Row0: [0]  [4]  [8]  [12]
 *   Row1: [1]  [5]  [9]  [13]
 *   Row2: [2]  [6]  [10] [14]
 *   Row3: [3]  [7]  [11] [15]
 */

// ═══════════════════════════════════════════════════════════════════════════════
//  TRANSFORMAÇÕES AES (CIFRAGEM)
// ═══════════════════════════════════════════════════════════════════════════════

/**
 * SubBytes — Substituição não-linear
 * Substitui cada byte do estado pelo valor correspondente na S-Box.
 * Isso quebra a linearidade e adiciona confusão.
 *
 * @param {Uint8Array} state - estado de 16 bytes (modificado in-place)
 */
function subBytes(state) {
  for (let i = 0; i < 16; i++) {
    state[i] = SBOX[state[i]];
  }
}

/**
 * ShiftRows — Rotação das linhas
 * Rotaciona cada linha da matriz para a esquerda:
 *   Linha 0: sem rotação
 *   Linha 1: rotaciona 1 posição
 *   Linha 2: rotaciona 2 posições
 *   Linha 3: rotaciona 3 posições
 *
 * Isso garante que bytes de diferentes colunas se misturem entre rodadas.
 *
 * @param {Uint8Array} state - estado de 16 bytes (modificado in-place)
 */
function shiftRows(state) {
  let tmp;

  // Linha 1 — rotação de 1
  tmp = state[1];
  state[1]  = state[5];
  state[5]  = state[9];
  state[9]  = state[13];
  state[13] = tmp;

  // Linha 2 — rotação de 2 (troca pares)
  tmp = state[2];  state[2]  = state[10]; state[10] = tmp;
  tmp = state[6];  state[6]  = state[14]; state[14] = tmp;

  // Linha 3 — rotação de 3 (equivale a rotação inversa de 1)
  tmp = state[15];
  state[15] = state[11];
  state[11] = state[7];
  state[7]  = state[3];
  state[3]  = tmp;
}

/**
 * MixColumns — Mistura de colunas
 * Trata cada coluna como um polinômio sobre GF(2^8) e multiplica
 * por uma matriz de mistura fixa:
 *   [2 3 1 1]
 *   [1 2 3 1]
 *   [1 1 2 3]
 *   [3 1 1 2]
 *
 * Isso proporciona difusão: cada byte de saída depende dos 4 bytes da coluna.
 *
 * @param {Uint8Array} state - estado de 16 bytes (modificado in-place)
 */
function mixColumns(state) {
  for (let col = 0; col < 4; col++) {
    const i = col * 4; // índice base da coluna
    const s0 = state[i],   s1 = state[i+1],
          s2 = state[i+2], s3 = state[i+3];

    // Multiplicação pela matriz de mistura usando gmul
    state[i]   = gmul(2,s0) ^ gmul(3,s1) ^ s2         ^ s3;
    state[i+1] = s0         ^ gmul(2,s1) ^ gmul(3,s2) ^ s3;
    state[i+2] = s0         ^ s1         ^ gmul(2,s2) ^ gmul(3,s3);
    state[i+3] = gmul(3,s0) ^ s1         ^ s2         ^ gmul(2,s3);
  }
}

/**
 * AddRoundKey — XOR com a subchave
 * Aplica XOR byte a byte entre o estado e a subchave da rodada atual.
 * É a única operação que envolve o material de chave.
 *
 * @param {Uint8Array} state    - estado de 16 bytes (modificado in-place)
 * @param {Uint8Array[]} roundKeys - array de subchaves geradas pelo Key Schedule
 * @param {number} round       - índice da rodada (0 a 10)
 */
function addRoundKey(state, roundKeys, round) {
  const rk = roundKeys[round];
  for (let i = 0; i < 16; i++) {
    state[i] ^= rk[i];
  }
}

// ═══════════════════════════════════════════════════════════════════════════════
//  TRANSFORMAÇÕES AES (DECIFRAGEM — inversas)
// ═══════════════════════════════════════════════════════════════════════════════

/**
 * InvSubBytes — SubBytes inverso
 * Substitui cada byte pela S-Box inversa.
 *
 * @param {Uint8Array} state
 */
function invSubBytes(state) {
  for (let i = 0; i < 16; i++) {
    state[i] = SBOX_INV[state[i]];
  }
}

/**
 * InvShiftRows — ShiftRows inverso
 * Rotaciona cada linha para a DIREITA:
 *   Linha 0: sem rotação
 *   Linha 1: rotaciona 1 para a direita
 *   Linha 2: rotaciona 2 para a direita
 *   Linha 3: rotaciona 3 para a direita
 *
 * @param {Uint8Array} state
 */
function invShiftRows(state) {
  let tmp;

  // Linha 1 — rotação direita de 1
  tmp = state[13];
  state[13] = state[9];
  state[9]  = state[5];
  state[5]  = state[1];
  state[1]  = tmp;

  // Linha 2 — rotação de 2
  tmp = state[2];  state[2]  = state[10]; state[10] = tmp;
  tmp = state[6];  state[6]  = state[14]; state[14] = tmp;

  // Linha 3 — rotação direita de 3
  tmp = state[3];
  state[3]  = state[7];
  state[7]  = state[11];
  state[11] = state[15];
  state[15] = tmp;
}

/**
 * InvMixColumns — MixColumns inverso
 * Multiplica por a matriz inversa:
 *   [14 11 13  9]
 *   [ 9 14 11 13]
 *   [13  9 14 11]
 *   [11 13  9 14]
 *
 * @param {Uint8Array} state
 */
function invMixColumns(state) {
  for (let col = 0; col < 4; col++) {
    const i = col * 4;
    const s0 = state[i],   s1 = state[i+1],
          s2 = state[i+2], s3 = state[i+3];

    state[i]   = gmul(14,s0) ^ gmul(11,s1) ^ gmul(13,s2) ^ gmul( 9,s3);
    state[i+1] = gmul( 9,s0) ^ gmul(14,s1) ^ gmul(11,s2) ^ gmul(13,s3);
    state[i+2] = gmul(13,s0) ^ gmul( 9,s1) ^ gmul(14,s2) ^ gmul(11,s3);
    state[i+3] = gmul(11,s0) ^ gmul(13,s1) ^ gmul( 9,s2) ^ gmul(14,s3);
  }
}

// ═══════════════════════════════════════════════════════════════════════════════
//  KEY SCHEDULE — Expansão de Chave
// ═══════════════════════════════════════════════════════════════════════════════

/**
 * keyExpansion — Gera as 11 subchaves (rodadas 0 a 10)
 *
 * Para AES-128:
 *   - Chave original: 16 bytes = 4 words de 32 bits
 *   - Subchaves geradas: 44 words (11 × 4 words)
 *
 * Regra de expansão:
 *   W[i] = W[i-4] XOR SubWord(RotWord(W[i-1])) XOR RCON[i/4-1]   (se i % 4 == 0)
 *   W[i] = W[i-4] XOR W[i-1]                                      (caso contrário)
 *
 * @param {Uint8Array} key - chave de 16 bytes
 * @returns {Uint8Array[]} - array de 11 subchaves, cada uma com 16 bytes
 */
function keyExpansion(key) {
  const Nk = 4;   // número de words na chave (4 para AES-128)
  const Nr = 10;  // número de rodadas
  const Nb = 4;   // número de colunas no bloco (sempre 4)

  // W é um array de 44 words, cada word = 4 bytes
  const W = new Array(Nb * (Nr + 1));

  // Copia a chave original para as primeiras 4 words
  for (let i = 0; i < Nk; i++) {
    W[i] = [key[4*i], key[4*i+1], key[4*i+2], key[4*i+3]];
  }

  // Gera as words restantes
  for (let i = Nk; i < Nb * (Nr + 1); i++) {
    let temp = [...W[i - 1]]; // cópia da word anterior

    if (i % Nk === 0) {
      // RotWord: rotaciona a word uma posição para a esquerda
      // [a0, a1, a2, a3] → [a1, a2, a3, a0]
      temp = [temp[1], temp[2], temp[3], temp[0]];

      // SubWord: aplica S-Box em cada byte da word
      temp = temp.map(b => SBOX[b]);

      // XOR com RCON (apenas o primeiro byte)
      temp[0] ^= RCON[i / Nk - 1];
    }

    // XOR com a word Nk posições atrás
    W[i] = W[i - Nk].map((b, j) => b ^ temp[j]);
  }

  // Agrupa as words em blocos de 4 (cada bloco = 1 subchave de 16 bytes)
  const roundKeys = [];
  for (let r = 0; r <= Nr; r++) {
    const rk = new Uint8Array(16);
    for (let col = 0; col < 4; col++) {
      for (let row = 0; row < 4; row++) {
        rk[col * 4 + row] = W[r * 4 + col][row];
      }
    }
    roundKeys.push(rk);
  }
  return roundKeys;
}

// ═══════════════════════════════════════════════════════════════════════════════
//  CIFRAR / DECIFRAR UM BLOCO (16 bytes)
// ═══════════════════════════════════════════════════════════════════════════════

/**
 * encryptBlock — Cifra um único bloco de 16 bytes com AES-128
 *
 * Estrutura das rodadas:
 *   Rodada 0  : AddRoundKey (apenas)
 *   Rodadas 1-9: SubBytes → ShiftRows → MixColumns → AddRoundKey
 *   Rodada 10 : SubBytes → ShiftRows → AddRoundKey (sem MixColumns)
 *
 * @param {Uint8Array} block     - bloco de 16 bytes (plaintext)
 * @param {Uint8Array[]} roundKeys - 11 subchaves
 * @returns {Uint8Array} - bloco cifrado de 16 bytes
 */
function encryptBlock(block, roundKeys) {
  // Cria cópia do estado (não modifica o array original)
  const state = new Uint8Array(block);

  // Rodada inicial: apenas XOR com a primeira subchave
  addRoundKey(state, roundKeys, 0);

  // Rodadas principais (1 a 9)
  for (let round = 1; round <= 9; round++) {
    subBytes(state);    // confusão: substituição não-linear
    shiftRows(state);   // difusão: rotação das linhas
    mixColumns(state);  // difusão: mistura das colunas
    addRoundKey(state, roundKeys, round);
  }

  // Rodada final (sem MixColumns)
  subBytes(state);
  shiftRows(state);
  addRoundKey(state, roundKeys, 10);

  return state;
}

/**
 * decryptBlock — Decifra um único bloco de 16 bytes com AES-128
 *
 * Estrutura das rodadas (inversas e em ordem inversa):
 *   Rodada 0  : AddRoundKey (com subchave 10)
 *   Rodadas 1-9: InvShiftRows → InvSubBytes → AddRoundKey → InvMixColumns
 *   Rodada 10 : InvShiftRows → InvSubBytes → AddRoundKey
 *
 * @param {Uint8Array} block
 * @param {Uint8Array[]} roundKeys
 * @returns {Uint8Array}
 */
function decryptBlock(block, roundKeys) {
  const state = new Uint8Array(block);

  // Começa pela última subchave
  addRoundKey(state, roundKeys, 10);

  // Rodadas inversas (9 a 1)
  for (let round = 9; round >= 1; round--) {
    invShiftRows(state);
    invSubBytes(state);
    addRoundKey(state, roundKeys, round);
    invMixColumns(state);
  }

  // Rodada inicial inversa
  invShiftRows(state);
  invSubBytes(state);
  addRoundKey(state, roundKeys, 0);

  return state;
}

// ═══════════════════════════════════════════════════════════════════════════════
//  PADDING PKCS#7
// ═══════════════════════════════════════════════════════════════════════════════

/**
 * pkcs7Pad — Aplica padding PKCS#7 ao plaintext
 *
 * O AES opera em blocos de 16 bytes. Se o texto não for múltiplo de 16,
 * precisamos completar o último bloco.
 *
 * PKCS#7: adiciona N bytes, cada um com o valor N.
 *   Exemplo: "HELLO" (5 bytes) → adiciona 11 bytes com valor 0x0b
 *   Se o texto já é múltiplo de 16, adiciona um bloco completo de 0x10.
 *
 * @param {Buffer} data
 * @returns {Buffer}
 */
function pkcs7Pad(data) {
  const padLen = 16 - (data.length % 16); // quantidade de bytes a adicionar
  const padding = Buffer.alloc(padLen, padLen); // cria buffer preenchido com padLen
  return Buffer.concat([data, padding]);
}

/**
 * pkcs7Unpad — Remove o padding PKCS#7
 *
 * Lê o valor do último byte e remove esse número de bytes do final.
 * Valida se o padding é consistente (todos os bytes de padding têm o mesmo valor).
 *
 * @param {Buffer} data
 * @returns {Buffer}
 */
function pkcs7Unpad(data) {
  const padLen = data[data.length - 1]; // último byte indica o tamanho do padding

  // Validação: o padding deve ser entre 1 e 16
  if (padLen === 0 || padLen > 16) {
    throw new Error('Padding inválido — senha incorreta ou dados corrompidos');
  }

  // Verifica se todos os bytes de padding têm o valor correto
  for (let i = data.length - padLen; i < data.length; i++) {
    if (data[i] !== padLen) {
      throw new Error('Padding inconsistente — senha incorreta ou dados corrompidos');
    }
  }

  return data.slice(0, data.length - padLen); // remove o padding
}

// ═══════════════════════════════════════════════════════════════════════════════
//  DERIVAÇÃO DE CHAVE (KDF)
// ═══════════════════════════════════════════════════════════════════════════════

/**
 * deriveKey — Deriva uma chave AES de 128 bits a partir de uma senha
 *
 * Usa PBKDF2 (Password-Based Key Derivation Function 2) com SHA-256.
 * PBKDF2 aplica a função de hash iterativamente, tornando ataques de
 * força bruta muito mais lentos.
 *
 * @param {string} password - senha fornecida pelo usuário
 * @param {Buffer} salt     - salt aleatório (16 bytes)
 * @returns {Buffer} - chave de 16 bytes (128 bits)
 */
function deriveKey(password, salt) {
  return crypto.pbkdf2Sync(
    password,   // senha
    salt,       // salt (previne ataques de dicionário pré-computados)
    100_000,    // iterações (alto custo computacional intencional)
    16,         // tamanho da chave em bytes (128 bits)
    'sha256'    // função de hash
  );
}

// ═══════════════════════════════════════════════════════════════════════════════
//  MODO CBC (Cipher Block Chaining)
// ═══════════════════════════════════════════════════════════════════════════════

/**
 * cbcEncrypt — Cifra todos os blocos no modo CBC
 *
 * No modo CBC, antes de cifrar cada bloco de plaintext, ele é XORado
 * com o bloco cifrado anterior (ou com o IV no primeiro bloco).
 *
 * Isso garante que blocos idênticos de plaintext produzam ciphertexts
 * diferentes, eliminando padrões visíveis.
 *
 * Esquema:
 *   C[0] = Encrypt(P[0] XOR IV)
 *   C[i] = Encrypt(P[i] XOR C[i-1])
 *
 * @param {Buffer} plaintext   - texto com padding aplicado (múltiplo de 16)
 * @param {Uint8Array[]} roundKeys
 * @param {Buffer} iv          - vetor de inicialização de 16 bytes
 * @returns {Buffer} - ciphertext
 */
function cbcEncrypt(plaintext, roundKeys, iv) {
  const blocks = plaintext.length / 16; // número de blocos
  const ciphertext = Buffer.alloc(plaintext.length);
  let prev = iv; // bloco anterior começa como IV

  for (let i = 0; i < blocks; i++) {
    // Extrai o bloco atual do plaintext
    const block = plaintext.slice(i * 16, (i + 1) * 16);

    // XOR do bloco com o bloco anterior (ou IV)
    const xored = new Uint8Array(16);
    for (let j = 0; j < 16; j++) {
      xored[j] = block[j] ^ prev[j];
    }

    // Cifra o resultado
    const encrypted = encryptBlock(xored, roundKeys);

    // Copia para o buffer de saída
    ciphertext.set(encrypted, i * 16);

    // Atualiza o "bloco anterior" para a próxima iteração
    prev = encrypted;
  }

  return ciphertext;
}

/**
 * cbcDecrypt — Decifra todos os blocos no modo CBC
 *
 * Inverso do CBC:
 *   P[0] = Decrypt(C[0]) XOR IV
 *   P[i] = Decrypt(C[i]) XOR C[i-1]
 *
 * @param {Buffer} ciphertext
 * @param {Uint8Array[]} roundKeys
 * @param {Buffer} iv
 * @returns {Buffer} - plaintext (com padding, ainda)
 */
function cbcDecrypt(ciphertext, roundKeys, iv) {
  const blocks = ciphertext.length / 16;
  const plaintext = Buffer.alloc(ciphertext.length);
  let prev = iv;

  for (let i = 0; i < blocks; i++) {
    const block = ciphertext.slice(i * 16, (i + 1) * 16);

    // Decifra o bloco
    const decrypted = decryptBlock(new Uint8Array(block), roundKeys);

    // XOR com o bloco anterior (ou IV) para obter o plaintext
    for (let j = 0; j < 16; j++) {
      plaintext[i * 16 + j] = decrypted[j] ^ prev[j];
    }

    // Atualiza o bloco anterior
    prev = block;
  }

  return plaintext;
}

// ═══════════════════════════════════════════════════════════════════════════════
//  API PÚBLICA
// ═══════════════════════════════════════════════════════════════════════════════

/**
 * encrypt — Cifra um texto com AES-128-CBC
 *
 * Fluxo:
 *   1. Gera salt aleatório (16 bytes)
 *   2. Gera IV aleatório (16 bytes)
 *   3. Deriva chave via PBKDF2 (senha + salt → 16 bytes)
 *   4. Expande a chave (Key Schedule → 11 subchaves)
 *   5. Aplica padding PKCS#7 ao plaintext
 *   6. Cifra com AES-128-CBC
 *   7. Retorna: salt (16) + IV (16) + ciphertext, codificado em Base64
 *
 * Formato de saída (Base64 de):
 *   [ salt (16 bytes) | IV (16 bytes) | ciphertext (N bytes) ]
 *
 * @param {string} text     - texto a ser cifrado
 * @param {string} password - senha do usuário
 * @returns {string} - string Base64 com salt + IV + ciphertext
 */
function encrypt(text, password) {
  // Geração de valores aleatórios seguros
  const salt = crypto.randomBytes(16); // salt único por cifragem
  const iv   = crypto.randomBytes(16); // IV único por cifragem

  // Derivação da chave a partir da senha e do salt
  const key = deriveKey(password, salt);

  // Expansão da chave em subchaves de rodada
  const roundKeys = keyExpansion(key);

  // Converte o texto para bytes e aplica padding
  const plaintext = pkcs7Pad(Buffer.from(text, 'utf8'));

  // Cifra no modo CBC
  const ciphertext = cbcEncrypt(plaintext, roundKeys, iv);

  // Concatena salt + IV + ciphertext e retorna em Base64
  const output = Buffer.concat([salt, iv, ciphertext]);
  return output.toString('base64');
}

/**
 * decrypt — Decifra um texto cifrado por encrypt()
 *
 * Fluxo inverso:
 *   1. Decodifica Base64 → bytes
 *   2. Separa salt (16), IV (16) e ciphertext
 *   3. Deriva a chave com a mesma senha e o salt extraído
 *   4. Expande a chave
 *   5. Decifra com AES-128-CBC
 *   6. Remove padding PKCS#7
 *   7. Converte bytes para string UTF-8
 *
 * Se a senha estiver errada, o PKCS#7 detectará padding inválido
 * e lançará um erro.
 *
 * @param {string} encryptedBase64 - saída de encrypt()
 * @param {string} password        - senha do usuário
 * @returns {string} - texto original
 */
function decrypt(encryptedBase64, password) {
  // Decodifica Base64 para buffer de bytes
  const data = Buffer.from(encryptedBase64, 'base64');

  // Extrai os componentes do buffer
  const salt       = data.slice(0, 16);          // primeiros 16 bytes: salt
  const iv         = data.slice(16, 32);         // próximos 16 bytes: IV
  const ciphertext = data.slice(32);             // restante: ciphertext

  // Deriva a mesma chave usando a senha e o salt armazenado
  const key = deriveKey(password, salt);

  // Expande a chave
  const roundKeys = keyExpansion(key);

  // Decifra no modo CBC
  const paddedPlaintext = cbcDecrypt(ciphertext, roundKeys, iv);

  // Remove o padding PKCS#7 (lança erro se senha errada)
  const plaintext = pkcs7Unpad(paddedPlaintext);

  // Converte os bytes para string e retorna
  return plaintext.toString('utf8');
}

// ═══════════════════════════════════════════════════════════════════════════════
//  EXPORTAÇÕES
// ═══════════════════════════════════════════════════════════════════════════════

module.exports = { encrypt, decrypt };

// ═══════════════════════════════════════════════════════════════════════════════
//  DEMONSTRAÇÃO (executar diretamente: node aes.js)
// ═══════════════════════════════════════════════════════════════════════════════

if (require.main === module) {
  console.log('╔══════════════════════════════════════════════╗');
  console.log('║   DEMONSTRAÇÃO — AES-128-CBC implementado   ║');
  console.log('╚══════════════════════════════════════════════╝\n');

  const senha = 'minha_senha_secreta_123';
  const textoOriginal = 'Olá! Esta é uma mensagem super secreta. 🔐';

  console.log('Texto original  :', textoOriginal);
  console.log('Senha           :', senha);
  console.log();

  // --- Cifragem ---
  console.log('⏳ Cifrando...');
  const inicio = Date.now();
  const cifrado = encrypt(textoOriginal, senha);
  console.log(`✅ Cifrado em ${Date.now() - inicio}ms`);
  console.log('Ciphertext (B64):', cifrado);
  console.log();

  // --- Decifragem com senha correta ---
  console.log('⏳ Decifrando com senha correta...');
  try {
    const decifrado = decrypt(cifrado, senha);
    console.log('✅ Texto decifrado:', decifrado);
    console.log('Verificação      :', decifrado === textoOriginal ? '✅ IGUAL ao original' : '❌ DIFERENTE');
  } catch (e) {
    console.error('❌ Erro:', e.message);
  }
  console.log();

  // --- Decifragem com senha errada ---
  console.log('⏳ Tentando decifrar com senha ERRADA...');
  try {
    const decifradoErrado = decrypt(cifrado, 'senha_errada');
    console.log('Texto decifrado (errado):', decifradoErrado);
  } catch (e) {
    console.log('✅ Erro esperado capturado:', e.message);
  }

  console.log('\n╔══════════════════════════════════════════════╗');
  console.log('║  Teste com múltiplos textos                 ║');
  console.log('╚══════════════════════════════════════════════╝\n');

  const testes = [
    'A',                                    // texto muito curto
    'Bloco exato 16 b',                    // exatamente 16 bytes
    'Dois blocos aqu!!AAAAAAAAAAAAAAAA',   // múltiplos blocos
    '12345678901234567890',                // 20 bytes
  ];

  for (const t of testes) {
    const enc = encrypt(t, 'abc');
    const dec = decrypt(enc, 'abc');
    const ok  = dec === t;
    console.log(`[${ok ? '✅' : '❌'}] "${t}" → len=${t.length} → OK=${ok}`);
  }
}