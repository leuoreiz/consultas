/**
 * Base64 com a biblioteca nativa do Node.js
 * O objeto Buffer já cuida de tudo: UTF-8, bits, bytes, etc.
 */

function codificar(texto) {
    return Buffer.from(texto, "utf8").toString("base64");
  }
  
  function decodificar(base64) {
    return Buffer.from(base64, "base64").toString("utf8");
  }
  
  // ─── TESTES ───────────────────────────────────────────────────────────────────
  
  const casos = [
    "Man",
    "Hello, World!",
    "Node.js do zero",
    "Olá, mundo!",
    "Base64 funciona! 🚀",
  ];
  
  for (const original of casos) {
    const codificado   = codificar(original);
    const decodificado = decodificar(codificado);
    const ok = decodificado === original ? "✅" : "❌";
  
    console.log(`Original    : ${original}`);
    console.log(`Codificado  : ${codificado}`);
    console.log(`Decodificado: ${decodificado} ${ok}`);
    console.log("─".repeat(40));
  }