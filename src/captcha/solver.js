import { loadImagePixels } from './images.js';
import { matchTemplate } from './match.js';

export async function solveSliderCaptcha(config, origin, src, cookies, options = {}) {
    const { userAgent = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36', maxAttempts = 3 } = options;
    if (!config.cstCaptcha || !config.cstApi) return null;

    for (let attempts = 0; attempts < maxAttempts; attempts++) {
        const createUrl = new URL(config.cstApi, origin);
        createUrl.searchParams.set('action', 'create');
        createUrl.searchParams.set('type', 'slide');

        const createResponse = await fetch(createUrl, {
            headers: {
                'User-Agent': userAgent,
                'Referer': src,
                'Cookie': cookies.header()
            }
        });
        cookies.update(createResponse);
        if (!createResponse.ok) throw new Error(`CAPTCHA create failed: ${createResponse.status}`);

        const createBody = await createResponse.text();
        let challenge;
        try {
            challenge = JSON.parse(createBody);
        } catch {
            challenge = null;
        }
        if (!challenge || !challenge.id || !challenge.bg || !challenge.piece) {
            throw new Error(`Invalid slider CAPTCHA challenge: ${createBody}`);
        }

        const bgUrl = new URL(challenge.bg, origin);
        const pieceUrl = new URL(challenge.piece, origin);
        const background = await loadImagePixels(bgUrl, cookies, src, userAgent);
        const pieceFull = await loadImagePixels(pieceUrl, cookies, src, userAgent);
        const crop = 3;

        const piece = {
            width: pieceFull.width - crop * 2,
            height: pieceFull.height - crop * 2,
            data: new Uint8Array((pieceFull.width - crop * 2) * (pieceFull.height - crop * 2))
        };
        for (let y = 0; y < piece.height; y++) {
            for (let x = 0; x < piece.width; x++) {
                piece.data[y * piece.width + x] = pieceFull.data[(y + crop) * pieceFull.width + x + crop];
            }
        }

        const match = matchTemplate(background, piece);
        const verifyUrl = new URL(config.cstApi, origin);
        verifyUrl.searchParams.set('action', 'verify');
        const solvedX = match.x + crop;

        const waitBeforeVerify = 1200 + Math.floor(Math.random() * 700);
        await new Promise((resolve) => setTimeout(resolve, waitBeforeVerify));

        const form = new URLSearchParams({
            id: challenge.id,
            x: String(solvedX),
            y: String(challenge.y ?? 0)
        });

        const verifyResponse = await fetch(verifyUrl, {
            method: 'POST',
            headers: {
                'User-Agent': userAgent,
                'Referer': src,
                'Cookie': cookies.header(),
                'Content-Type': 'application/x-www-form-urlencoded'
            },
            body: form
        });
        cookies.update(verifyResponse);
        const body = await verifyResponse.text();

        let result;
        try {
            result = JSON.parse(body);
        } catch {
            result = { raw: body };
        }
        console.log('CAPTCHA verify result:', JSON.stringify(result));

        if (!verifyResponse.ok) {
            throw new Error(`CAPTCHA verify failed: ${verifyResponse.status} ${body}`);
        }

        const token = result.apiToken || result.token || result.api_token || result.captchaToken || result.ticket;
        if (result.success && token) {
            return { challenge, match, result, token };
        }

        if (result.error === 'too_fast') {
            const retrySeconds = Math.max(1, Number(result.retry_after) || 2);
            console.log(`CAPTCHA locked for ${retrySeconds}s; waiting before a fresh challenge...`);
            await new Promise((resolve) => setTimeout(resolve, (retrySeconds + 1) * 1000));
            continue;
        }

        if (result.retry_after) {
            await new Promise((resolve) => setTimeout(resolve, Number(result.retry_after) * 1000));
        }
    }

    throw new Error('CAPTCHA verification was not accepted after max attempts');
}
