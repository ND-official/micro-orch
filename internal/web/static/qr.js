// Self-contained ISO/IEC 18004 QR Code SVG Generator (Byte Mode, Error Correction Level M, Versions 1-10)
// Runs 100% offline in the browser — TOTP secrets never leave the user's device.
window.MicroOrchQR = (() => {
  // Version 1..10 specs for EC Level M: [totalCodewords, ecCodewordsPerBlock, numBlocksGroup1, dataCwGroup1, numBlocksGroup2, dataCwGroup2]
  const VER_M = [
    null,
    [26, 10, 1, 16, 0, 0],     // V1  (21x21, cap 14B)
    [44, 16, 1, 28, 0, 0],     // V2  (25x25, cap 26B)
    [70, 26, 1, 44, 0, 0],     // V3  (29x29, cap 42B)
    [100, 18, 2, 32, 0, 0],    // V4  (33x33, cap 62B)
    [134, 24, 2, 43, 0, 0],    // V5  (37x37, cap 84B)
    [172, 16, 4, 27, 0, 0],    // V6  (41x41, cap 106B)
    [196, 18, 4, 31, 0, 0],    // V7  (45x45, cap 122B)
    [242, 22, 2, 38, 2, 39],   // V8  (49x49, cap 152B)
    [292, 22, 3, 36, 2, 37],   // V9  (53x53, cap 180B)
    [346, 26, 4, 43, 1, 44],   // V10 (57x57, cap 213B)
  ];

  const ALIGN_POS = [
    null,
    [],
    [6, 18],
    [6, 22],
    [6, 26],
    [6, 30],
    [6, 34],
    [6, 22, 38],
    [6, 24, 42],
    [6, 26, 46],
    [6, 28, 50],
  ];

  // GF(256) with primitive polynomial 0x11d
  const GF_EXP = new Uint8Array(512);
  const GF_LOG = new Uint8Array(256);
  {
    let x = 1;
    for (let i = 0; i < 255; i++) {
      GF_EXP[i] = x;
      GF_LOG[x] = i;
      x <<= 1;
      if (x & 0x100) x ^= 0x11d;
    }
    for (let i = 255; i < 512; i++) GF_EXP[i] = GF_EXP[i - 255];
  }

  function gfMul(a, b) {
    if (a === 0 || b === 0) return 0;
    return GF_EXP[GF_LOG[a] + GF_LOG[b]];
  }

  function rsGeneratorPoly(degree) {
    let poly = [1];
    for (let i = 0; i < degree; i++) {
      const next = new Array(poly.length + 1).fill(0);
      const factor = GF_EXP[i];
      for (let j = 0; j < poly.length; j++) {
        next[j] ^= poly[j];
        next[j + 1] ^= gfMul(poly[j], factor);
      }
      poly = next;
    }
    return poly;
  }

  function rsRemainder(data, ecLen) {
    const gen = rsGeneratorPoly(ecLen);
    const rem = new Uint8Array(ecLen);
    for (let i = 0; i < data.length; i++) {
      const factor = data[i] ^ rem[0];
      for (let j = 0; j < ecLen - 1; j++) rem[j] = rem[j + 1];
      rem[ecLen - 1] = 0;
      if (factor !== 0) {
        for (let j = 0; j < ecLen; j++) {
          rem[j] ^= gfMul(gen[j + 1], factor);
        }
      }
    }
    return rem;
  }

  function chooseVersion(byteLen) {
    for (let v = 1; v <= 10; v++) {
      const [, , b1, d1, b2, d2] = VER_M[v];
      const totalDataBytes = b1 * d1 + b2 * d2;
      const headerBits = 4 + (v <= 9 ? 8 : 16); // Mode(4) + Count(8 or 16)
      const capBytes = Math.floor((totalDataBytes * 8 - headerBits) / 8);
      if (byteLen <= capBytes) return v;
    }
    throw new Error("QR input too long");
  }

  function encodeData(bytes, version) {
    const [, ecPerBlock, b1, d1, b2, d2] = VER_M[version];
    const totalDataBytes = b1 * d1 + b2 * d2;
    const bits = [];
    const pushBits = (val, len) => {
      for (let i = len - 1; i >= 0; i--) bits.push((val >>> i) & 1);
    };

    pushBits(0b0100, 4); // Byte mode
    pushBits(bytes.length, version <= 9 ? 8 : 16);
    for (const b of bytes) pushBits(b, 8);

    // Terminator + pad to byte boundary
    const maxBits = totalDataBytes * 8;
    const term = Math.min(4, maxBits - bits.length);
    pushBits(0, term);
    while (bits.length % 8 !== 0) bits.push(0);

    const data = new Uint8Array(totalDataBytes);
    for (let i = 0; i < bits.length / 8; i++) {
      let byte = 0;
      for (let j = 0; j < 8; j++) byte = (byte << 1) | bits[i * 8 + j];
      data[i] = byte;
    }
    const padBytes = [0xec, 0x11];
    for (let i = bits.length / 8, p = 0; i < totalDataBytes; i++, p++) {
      data[i] = padBytes[p & 1];
    }

    // Split into blocks + compute RS EC per block
    const dataBlocks = [];
    const ecBlocks = [];
    let offset = 0;
    for (let i = 0; i < b1; i++) {
      const blk = data.slice(offset, offset + d1);
      offset += d1;
      dataBlocks.push(blk);
      ecBlocks.push(rsRemainder(blk, ecPerBlock));
    }
    for (let i = 0; i < b2; i++) {
      const blk = data.slice(offset, offset + d2);
      offset += d2;
      dataBlocks.push(blk);
      ecBlocks.push(rsRemainder(blk, ecPerBlock));
    }

    // Interleave data codewords, then EC codewords
    const out = [];
    const maxDataLen = Math.max(d1, d2);
    for (let i = 0; i < maxDataLen; i++) {
      for (const blk of dataBlocks) if (i < blk.length) out.push(blk[i]);
    }
    for (let i = 0; i < ecPerBlock; i++) {
      for (const blk of ecBlocks) out.push(blk[i]);
    }
    return out;
  }

  function makeMatrix(version, codewords) {
    const size = version * 4 + 17;
    const modules = Array.from({ length: size }, () => new Int8Array(size)); // 0=light, 1=dark
    const isFunc = Array.from({ length: size }, () => new Uint8Array(size));

    const setFunc = (r, c, dark) => {
      if (r >= 0 && r < size && c >= 0 && c < size) {
        modules[r][c] = dark ? 1 : 0;
        isFunc[r][c] = 1;
      }
    };

    // Finder patterns + separators
    const drawFinder = (tr, tc) => {
      for (let dr = -1; dr <= 7; dr++) {
        for (let dc = -1; dc <= 7; dc++) {
          const r = tr + dr, c = tc + dc;
          if (r < 0 || r >= size || c < 0 || c >= size) continue;
          const dark =
            (dr >= 0 && dr <= 6 && (dc === 0 || dc === 6)) ||
            (dc >= 0 && dc <= 6 && (dr === 0 || dr === 6)) ||
            (dr >= 2 && dr <= 4 && dc >= 2 && dc <= 4);
          setFunc(r, c, dark);
        }
      }
    };
    drawFinder(0, 0);
    drawFinder(0, size - 7);
    drawFinder(size - 7, 0);

    // Timing patterns
    for (let i = 8; i < size - 8; i++) {
      setFunc(6, i, (i & 1) === 0);
      setFunc(i, 6, (i & 1) === 0);
    }

    // Alignment patterns
    const pos = ALIGN_POS[version];
    for (let i = 0; i < pos.length; i++) {
      for (let j = 0; j < pos.length; j++) {
        if ((i === 0 && j === 0) || (i === 0 && j === pos.length - 1) || (i === pos.length - 1 && j === 0)) continue;
        const r = pos[i], c = pos[j];
        for (let dr = -2; dr <= 2; dr++) {
          for (let dc = -2; dc <= 2; dc++) {
            const dark = Math.max(Math.abs(dr), Math.abs(dc)) !== 1;
            setFunc(r + dr, c + dc, dark);
          }
        }
      }
    }

    // Reserve format info areas + dark module
    for (let i = 0; i <= 8; i++) {
      if (!isFunc[8][i]) setFunc(8, i, false);
      if (!isFunc[i][8]) setFunc(i, 8, false);
    }
    for (let i = size - 8; i < size; i++) {
      if (!isFunc[8][i]) setFunc(8, i, false);
      if (!isFunc[i][8]) setFunc(i, 8, false);
    }
    setFunc(size - 8, 8, true);

    // Reserve version info for v >= 7
    if (version >= 7) {
      let rem = version << 12;
      for (let i = 5; i >= 0; i--) {
        if (rem & (1 << (i + 12))) rem ^= 0x1f25 << i;
      }
      const vbits = (version << 12) | rem;
      for (let i = 0; i < 18; i++) {
        const bit = ((vbits >>> i) & 1) !== 0;
        const a = size - 11 + (i % 3);
        const b = Math.floor(i / 3);
        setFunc(a, b, bit);
        setFunc(b, a, bit);
      }
    }

    // Place data bits in zigzag columns
    let bitIdx = 0;
    const totalBits = codewords.length * 8;
    for (let right = size - 1; right >= 1; right -= 2) {
      if (right === 6) right = 5;
      for (let vert = 0; vert < size; vert++) {
        for (let j = 0; j < 2; j++) {
          const x = right - j;
          const upward = ((right + 1) & 2) === 0;
          const y = upward ? size - 1 - vert : vert;
          if (!isFunc[y][x]) {
            let dark = 0;
            if (bitIdx < totalBits) {
              dark = (codewords[bitIdx >>> 3] >>> (7 - (bitIdx & 7))) & 1;
            }
            modules[y][x] = dark;
            bitIdx++;
          }
        }
      }
    }

    // Apply Mask 0..7 and pick lowest penalty
    const maskFn = [
      (r, c) => (r + c) % 2 === 0,
      (r) => r % 2 === 0,
      (_, c) => c % 3 === 0,
      (r, c) => (r + c) % 3 === 0,
      (r, c) => (Math.floor(r / 2) + Math.floor(c / 3)) % 2 === 0,
      (r, c) => ((r * c) % 2) + ((r * c) % 3) === 0,
      (r, c) => (((r * c) % 2) + ((r * c) % 3)) % 2 === 0,
      (r, c) => (((r + c) % 2) + ((r * c) % 3)) % 2 === 0,
    ];

    function writeFormat(mat, mask) {
      // EC Level M = 0b00
      const data5 = (0b00 << 3) | mask;
      let rem = data5 << 10;
      for (let i = 4; i >= 0; i--) {
        if (rem & (1 << (i + 10))) rem ^= 0x537 << i;
      }
      const bits = ((data5 << 10) | rem) ^ 0x5412;

      for (let i = 0; i <= 5; i++) mat[8][i] = (bits >>> (14 - i)) & 1;
      mat[8][7] = (bits >>> 8) & 1;
      mat[8][8] = (bits >>> 7) & 1;
      mat[7][8] = (bits >>> 6) & 1;
      for (let i = 9; i < 15; i++) mat[14 - i][8] = (bits >>> (14 - i)) & 1;

      for (let i = 0; i < 7; i++) mat[size - 1 - i][8] = (bits >>> i) & 1;
      for (let i = 7; i < 15; i++) mat[8][size - 15 + i] = (bits >>> i) & 1;
    }

    function scorePenalty(mat) {
      let pen = 0;
      for (let r = 0; r < size; r++) {
        let run = 1;
        for (let c = 1; c < size; c++) {
          if (mat[r][c] === mat[r][c - 1]) {
            run++;
            if (run === 5) pen += 3;
            else if (run > 5) pen += 1;
          } else run = 1;
        }
      }
      for (let c = 0; c < size; c++) {
        let run = 1;
        for (let r = 1; r < size; r++) {
          if (mat[r][c] === mat[r - 1][c]) {
            run++;
            if (run === 5) pen += 3;
            else if (run > 5) pen += 1;
          } else run = 1;
        }
      }
      for (let r = 0; r < size - 1; r++) {
        for (let c = 0; c < size - 1; c++) {
          const v = mat[r][c];
          if (v === mat[r][c + 1] && v === mat[r + 1][c] && v === mat[r + 1][c + 1]) pen += 3;
        }
      }
      return pen;
    }

    let bestMat = null;
    let bestPen = Infinity;
    for (let m = 0; m < 8; m++) {
      const cand = modules.map((row) => new Int8Array(row));
      for (let r = 0; r < size; r++) {
        for (let c = 0; c < size; c++) {
          if (!isFunc[r][c] && maskFn[m](r, c)) cand[r][c] ^= 1;
        }
      }
      writeFormat(cand, m);
      const pen = scorePenalty(cand);
      if (pen < bestPen) {
        bestPen = pen;
        bestMat = cand;
      }
    }
    return bestMat;
  }

  function toSVG(text, px = 216) {
    const bytes = new TextEncoder().encode(text);
    const version = chooseVersion(bytes.length);
    const codewords = encodeData(bytes, version);
    const mat = makeMatrix(version, codewords);
    const n = mat.length;
    const quiet = 4;
    const total = n + quiet * 2;
    let d = "";
    for (let r = 0; r < n; r++) {
      for (let c = 0; c < n; c++) {
        if (mat[r][c]) {
          d += `M${c + quiet},${r + quiet}h1v1h-1z`;
        }
      }
    }
    return `<svg xmlns="http://www.w3.org/2000/svg" width="${px}" height="${px}" viewBox="0 0 ${total} ${total}" shape-rendering="crispEdges"><rect width="${total}" height="${total}" fill="#ffffff"/><path d="${d}" fill="#0f172a"/></svg>`;
  }

  return { toSVG };
})();
