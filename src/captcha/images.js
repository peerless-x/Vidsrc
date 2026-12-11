async function decompressDeflate(compressedUint8Array) {
    if (typeof DecompressionStream !== 'undefined') {
        try {
            const ds = new DecompressionStream('deflate');
            const writer = ds.writable.getWriter();
            writer.write(compressedUint8Array);
            writer.close();
            const response = new Response(ds.readable);
            const arrayBuffer = await response.arrayBuffer();
            return new Uint8Array(arrayBuffer);
        } catch {
            const ds = new DecompressionStream('deflate-raw');
            const writer = ds.writable.getWriter();
            writer.write(compressedUint8Array.subarray(2, compressedUint8Array.length - 4));
            writer.close();
            const response = new Response(ds.readable);
            const arrayBuffer = await response.arrayBuffer();
            return new Uint8Array(arrayBuffer);
        }
    }
    throw new Error('DecompressionStream is not available in this environment');
}

export async function decodePng(buffer) {
    const signature = [137, 80, 78, 71, 13, 10, 26, 10];
    for (let i = 0; i < 8; i++) {
        if (buffer[i] !== signature[i]) throw new Error('Not a valid PNG file');
    }

    let offset = 8;
    let width = 0, height = 0, colorType = 0;
    const idatChunks = [];

    while (offset < buffer.length) {
        const length = (buffer[offset] << 24) | (buffer[offset + 1] << 16) | (buffer[offset + 2] << 8) | buffer[offset + 3];
        const type = String.fromCharCode(buffer[offset + 4], buffer[offset + 5], buffer[offset + 6], buffer[offset + 7]);
        offset += 8;

        if (type === 'IHDR') {
            width = (buffer[offset] << 24) | (buffer[offset + 1] << 16) | (buffer[offset + 2] << 8) | buffer[offset + 3];
            height = (buffer[offset + 4] << 24) | (buffer[offset + 5] << 16) | (buffer[offset + 6] << 8) | buffer[offset + 7];
            colorType = buffer[offset + 9];
        } else if (type === 'IDAT') {
            idatChunks.push(buffer.subarray(offset, offset + length));
        } else if (type === 'IEND') {
            break;
        }
        offset += length + 4;
    }

    let totalLength = 0;
    for (const chunk of idatChunks) totalLength += chunk.length;
    const compressed = new Uint8Array(totalLength);
    let curr = 0;
    for (const chunk of idatChunks) {
        compressed.set(chunk, curr);
        curr += chunk.length;
    }

    const uncompressed = await decompressDeflate(compressed);
    const bpp = colorType === 6 ? 4 : (colorType === 2 ? 3 : (colorType === 0 ? 1 : 4));
    const scanlineLength = 1 + width * bpp;
    const grayscale = new Uint8Array(width * height);

    let prevScanline = new Uint8Array(width * bpp);

    for (let y = 0; y < height; y++) {
        const scanlineStart = y * scanlineLength;
        const filterType = uncompressed[scanlineStart];
        const currentScanline = new Uint8Array(width * bpp);

        for (let x = 0; x < width * bpp; x++) {
            const rawByte = uncompressed[scanlineStart + 1 + x];
            let byteVal = 0;

            if (filterType === 0) {
                byteVal = rawByte;
            } else if (filterType === 1) {
                const a = x >= bpp ? currentScanline[x - bpp] : 0;
                byteVal = (rawByte + a) & 0xff;
            } else if (filterType === 2) {
                const b = prevScanline[x];
                byteVal = (rawByte + b) & 0xff;
            } else if (filterType === 3) {
                const a = x >= bpp ? currentScanline[x - bpp] : 0;
                const b = prevScanline[x];
                byteVal = (rawByte + Math.floor((a + b) / 2)) & 0xff;
            } else if (filterType === 4) {
                const a = x >= bpp ? currentScanline[x - bpp] : 0;
                const b = prevScanline[x];
                const c = x >= bpp ? prevScanline[x - bpp] : 0;
                const p = a + b - c;
                const pa = Math.abs(p - a);
                const pb = Math.abs(p - b);
                const pc = Math.abs(p - c);
                let pr;
                if (pa <= pb && pa <= pc) pr = a;
                else if (pb <= pc) pr = b;
                else pr = c;
                byteVal = (rawByte + pr) & 0xff;
            }
            currentScanline[x] = byteVal;
        }

        prevScanline = currentScanline;

        for (let px = 0; px < width; px++) {
            if (bpp === 4 || bpp === 3) {
                const r = currentScanline[px * bpp];
                const g = currentScanline[px * bpp + 1];
                const b = currentScanline[px * bpp + 2];
                grayscale[y * width + px] = Math.round(0.299 * r + 0.587 * g + 0.114 * b);
            } else if (bpp === 1) {
                grayscale[y * width + px] = currentScanline[px];
            }
        }
    }

    return { data: grayscale, width, height };
}

export async function loadImagePixels(url, cookies, referer, userAgent) {
    const response = await fetch(url, {
        headers: {
            'User-Agent': userAgent || 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36',
            'Referer': referer,
            'Cookie': cookies.header()
        }
    });
    if (!response.ok) throw new Error(`CAPTCHA image request failed: ${response.status}`);
    cookies.update(response);
    const arrayBuffer = await response.arrayBuffer();
    return decodePng(new Uint8Array(arrayBuffer));
}
