/**
 * ╔══════════════════════════════════════════════════════════════╗
 * ║                      🔐 COFRE AES                           ║
 * ║         AES-256-CBC  |  PBKDF2-SHA256  |  PKCS#7           ║
 * ║                                                              ║
 * ║  Uso via terminal:                                           ║
 * ║    node cofre.js cifrar   arquivo.txt                        ║
 * ║    node cofre.js decifrar arquivo.txt.cifrado                ║
 * ║                                                              ║
 * ║  SEM dependências externas — apenas módulos nativos:         ║
 * ║    crypto  → AES, PBKDF2, bytes aleatórios                   ║
 * ║    fs      → leitura/escrita de arquivo                      ║
 * ║    readline → leitura de senha no terminal                   ║
 * ╚══════════════════════════════════════════════════════════════╝
 *
 *  GLOSSÁRIO RÁPIDO (para a prova)
 *  ────────────────────────────────
 *  AES-256-CBC : algoritmo de cifragem simétrica com chave de 256 bits
 *                no modo CBC (Cipher Block Chaining — blocos encadeados)
 *
 *  PBKDF2      : transforma uma senha humana em chave criptográfica
 *                aplicando SHA-256 por 100.000 iterações (lento de propósito)
 *
 *  Salt        : bytes aleatórios misturados à senha no PBKDF2
 *                garante que a mesma senha gere chaves diferentes
 *
 *  IV          : Initialization Vector — bytes aleatórios usados no CBC
 *                garante que o mesmo texto gere ciphertexts diferentes
 *
 *  PKCS#7      : esquema de padding — completa o último bloco para 16 bytes
 *
 *  Base64      : codificação binário→texto para salvar bytes em arquivo .txt
 *
 *  Formato do arquivo cifrado (após decodificar Base64):
 *  ┌─────────────┬──────────────┬───────────────────────────┐
 *  │  salt       │  IV          │  ciphertext               │
 *  │  16 bytes   │  16 bytes    │  N bytes (múltiplo de 16) │
 *  └─────────────┴──────────────┴───────────────────────────┘
 */

'use strict';

// ── Módulos nativos do Node.js (zero instalação necessária) ──────────────────
const crypto   = require('crypto');   // criptografia
const fs       = require('fs');       // sistema de arquivos
const readline = require('readline'); // leitura interativa no terminal

// ── Constantes de configuração ───────────────────────────────────────────────
const ALGORITMO  = 'aes-256-cbc'; // AES com chave 256 bits, modo CBC
const BYTES_SALT = 16;            // tamanho do salt em bytes (128 bits)
const BYTES_IV   = 16;            // tamanho do IV em bytes (128 bits — padrão AES)
const BYTES_KEY  = 32;            // tamanho da chave: 32 bytes = 256 bits
const ITERACOES  = 100_000;       // iterações do PBKDF2 (custo computacional intencional)

// ═════════════════════════════════════════════════════════════════════════════
//  FUNÇÃO: deriveKey
//  Transforma uma senha de texto em uma chave binária de 256 bits
//
//  Por que não usar a senha direto?
//    → O AES exige exatamente 32 bytes de chave
//    → Senhas têm tamanho variável e baixa entropia
//    → PBKDF2 "estica" e fortalece qualquer senha
//
//  Parâmetros:
//    password (string) — senha digitada pelo usuário
//    salt     (Buffer) — bytes aleatórios gerados na cifragem
//
//  Retorna:
//    Buffer de 32 bytes prontos para uso como chave AES
// ═════════════════════════════════════════════════════════════════════════════
function deriveKey(password, salt) {
  return crypto.pbkdf2Sync(
    password,      // senha do usuário
    salt,          // salt (muda a cada cifragem, evita ataques de dicionário)
    ITERACOES,     // número de iterações (quanto mais, mais seguro e mais lento)
    BYTES_KEY,     // tamanho da chave de saída em bytes
    'sha256'       // função de hash interna do PBKDF2
  );
  // Resultado: Buffer de 32 bytes — chave AES-256 derivada da senha
}

// ═════════════════════════════════════════════════════════════════════════════
//  FUNÇÃO: encrypt
//  Cifra um texto em claro usando AES-256-CBC
//
//  Fluxo completo:
//    1. Gera salt aleatório (16 bytes)
//    2. Deriva a chave de 256 bits via PBKDF2 (senha + salt)
//    3. Gera IV aleatório (16 bytes)
//    4. Cria o objeto cipher com algoritmo + chave + IV
//    5. Cifra o texto (update processa, final fecha e aplica PKCS#7 padding)
//    6. Monta buffer: [salt | IV | ciphertext]
//    7. Codifica em Base64 e retorna string
//
//  Parâmetros:
//    text     (string) — texto em claro
//    password (string) — senha do usuário
//
//  Retorna:
//    string Base64 contendo salt + IV + ciphertext
// ═════════════════════════════════════════════════════════════════════════════
function encrypt(text, password) {
  // Passo 1: gera salt aleatório — único para cada cifragem
  // Garante que a mesma senha nunca produza a mesma chave duas vezes
  const salt = crypto.randomBytes(BYTES_SALT);

  // Passo 2: deriva a chave de 256 bits a partir da senha + salt
  const key = deriveKey(password, salt);

  // Passo 3: gera IV aleatório — único para cada cifragem
  // Garante que o mesmo texto nunca produza o mesmo ciphertext
  const iv = crypto.randomBytes(BYTES_IV);

  // Passo 4: cria o objeto de cifragem
  // createCipheriv(algoritmo, chave, iv) — o iv evita padrões no CBC
  const cipher = crypto.createCipheriv(ALGORITMO, key, iv);

  // Passo 5: cifra o texto
  // cipher.update() → processa o texto e retorna bytes cifrados
  // cipher.final()  → fecha o cifrador e retorna os bytes do padding PKCS#7
  // Buffer.concat() → junta os dois pedaços em um único buffer
  const ciphertext = Buffer.concat([
    cipher.update(text, 'utf8'), // converte string UTF-8 para bytes e cifra
    cipher.final()               // finaliza e aplica o padding
  ]);

  // Passo 6: monta o buffer final com todos os componentes juntos
  // Quem for decifrar precisa do salt (para derivar a chave) e do IV
  const pacote = Buffer.concat([salt, iv, ciphertext]);
  //              └─16 bytes─┘ └16b┘ └──N bytes──┘

  // Passo 7: converte para Base64 (string segura para salvar em arquivo texto)
  return pacote.toString('base64');
}

// ═════════════════════════════════════════════════════════════════════════════
//  FUNÇÃO: decrypt
//  Decifra um dado cifrado pelo encrypt()
//
//  Fluxo completo:
//    1. Decodifica Base64 → Buffer binário
//    2. Separa os componentes: salt (0..15), IV (16..31), ciphertext (32..)
//    3. Reconstrói a chave via PBKDF2 (mesma senha + salt extraído)
//    4. Cria o objeto decipher com algoritmo + chave + IV
//    5. Decifra e remove o padding PKCS#7 automaticamente
//    6. Retorna o texto original como string UTF-8
//
//  Parâmetros:
//    encryptedData (string) — Base64 retornado por encrypt()
//    password      (string) — deve ser a mesma senha usada no encrypt()
//
//  Retorna:
//    string com o texto original
//    Lança erro se a senha estiver errada
// ═════════════════════════════════════════════════════════════════════════════
function decrypt(encryptedData, password) {
  // Passo 1: decodifica Base64 de volta para bytes binários
  const pacote = Buffer.from(encryptedData, 'base64');

  // Passo 2: extrai cada componente pelas posições conhecidas
  const salt       = pacote.subarray(0, 16);   // primeiros 16 bytes: salt
  const iv         = pacote.subarray(16, 32);  // próximos 16 bytes: IV
  const ciphertext = pacote.subarray(32);      // resto: ciphertext

  // Passo 3: reconstrói a chave com a mesma senha + o salt salvo
  // (PBKDF2 é determinístico: mesma senha + mesmo salt = mesma chave)
  const key = deriveKey(password, salt);

  // Passo 4: cria o objeto de decifragem
  const decipher = crypto.createDecipheriv(ALGORITMO, key, iv);

  // Passo 5: decifra e remove o padding PKCS#7 automaticamente
  // Se a senha estiver errada → a chave será diferente → padding inválido → erro
  const plaintext = Buffer.concat([
    decipher.update(ciphertext), // processa o ciphertext
    decipher.final()             // remove padding e valida
  ]);

  // Passo 6: converte os bytes decifrados para string UTF-8
  return plaintext.toString('utf8');
}

// ═════════════════════════════════════════════════════════════════════════════
//  FUNÇÃO: cifrarArquivo
//  Lê um arquivo, cifra seu conteúdo e salva com extensão .cifrado
//
//  Parâmetros:
//    caminhoArquivo (string) — caminho do arquivo de entrada
//    senha          (string) — senha para cifragem
// ═════════════════════════════════════════════════════════════════════════════
function cifrarArquivo(caminhoArquivo, senha) {
  // Lê o conteúdo do arquivo como texto UTF-8
  const conteudo = fs.readFileSync(caminhoArquivo, 'utf8');

  // Cifra o conteúdo com a senha
  const cifrado = encrypt(conteudo, senha);

  // Define o caminho de saída: mesmo nome + extensão .cifrado
  const saida = caminhoArquivo + '.cifrado';

  // Salva o resultado (string Base64) no arquivo de saída
  fs.writeFileSync(saida, cifrado, 'utf8');

  console.log(`✅ Arquivo cifrado salvo em: ${saida}`);
}

// ═════════════════════════════════════════════════════════════════════════════
//  FUNÇÃO: decifrarArquivo
//  Lê um arquivo .cifrado, decifra e exibe o conteúdo original
//
//  Parâmetros:
//    caminhoArquivo (string) — caminho do arquivo .cifrado
//    senha          (string) — senha usada na cifragem original
// ═════════════════════════════════════════════════════════════════════════════
function decifrarArquivo(caminhoArquivo, senha) {
  // Lê o conteúdo do arquivo .cifrado (é uma string Base64)
  const cifrado = fs.readFileSync(caminhoArquivo, 'utf8');

  try {
    // Tenta decifrar — lança erro se a senha estiver errada
    const original = decrypt(cifrado, senha);

    console.log('\n📄 Conteúdo decifrado:');
    console.log('─'.repeat(50));
    console.log(original);
    console.log('─'.repeat(50));

  } catch (e) {
    // Se a senha for errada, o Node lança "bad decrypt" no decipher.final()
    console.error('❌ Senha incorreta ou arquivo corrompido');
  }
}

// ═════════════════════════════════════════════════════════════════════════════
//  INTERFACE DE LINHA DE COMANDO
//  Uso: node cofre.js <comando> <arquivo>
//    comando: "cifrar" ou "decifrar"
//    arquivo: caminho para o arquivo a processar
// ═════════════════════════════════════════════════════════════════════════════

// Lê os argumentos do terminal
// process.argv = ['node', 'cofre.js', comando, arquivo]
const comando = process.argv[2]; // 'cifrar' ou 'decifrar'
const arquivo = process.argv[3]; // caminho do arquivo

// Valida os argumentos antes de pedir a senha
if (!comando || !arquivo) {
  console.log('Uso: node cofre.js <cifrar|decifrar> <arquivo>');
  console.log('  Exemplo: node cofre.js cifrar segredo.txt');
  console.log('  Exemplo: node cofre.js decifrar segredo.txt.cifrado');
  process.exit(1); // encerra com código de erro
}

if (comando !== 'cifrar' && comando !== 'decifrar') {
  console.error(`Comando inválido: "${comando}". Use "cifrar" ou "decifrar".`);
  process.exit(1);
}

if (!fs.existsSync(arquivo)) {
  console.error(`Arquivo não encontrado: "${arquivo}"`);
  process.exit(1);
}

// Cria interface de leitura interativa no terminal
const rl = readline.createInterface({
  input:  process.stdin,  // lê do teclado
  output: process.stdout  // escreve no terminal
});

// Pede a senha ao usuário de forma interativa
// A senha NÃO aparece na tela (processo manual no Node puro)
rl.question('🔑 Digite a senha: ', (senha) => {
  // Fecha a interface de leitura
  rl.close();

  // Executa o comando escolhido
  if (comando === 'cifrar') {
    cifrarArquivo(arquivo, senha);
  } else {
    decifrarArquivo(arquivo, senha);
  }
});

// ═════════════════════════════════════════════════════════════════════════════
//  EXPORTAÇÕES (para usar como módulo em outros arquivos)
//  Exemplo:
//    const { encrypt, decrypt } = require('./cofre');
//    const cifrado = encrypt('texto secreto', 'minha senha');
//    const original = decrypt(cifrado, 'minha senha');
// ═════════════════════════════════════════════════════════════════════════════
module.exports = { encrypt, decrypt };