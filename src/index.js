import { CookieJar } from './captcha/jar.js';
import { solveSliderCaptcha } from './captcha/solver.js';
import { resolveSourcePage, resolvePlayerConfig } from './flow/resolve.js';
import { fetchEncryptedStreamUrls } from './flow/stream.js';
import { decryptLiveStreamUrls } from './wasm/key-recovery.js';

export class VidsrcExtractor {
    constructor(options = {}) {
        this.baseUrl = options.baseUrl || 'https://vidsrc.sh';
        this.userAgent = options.userAgent || 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36';
    }

    async extract(target = {}) {
        const type = target.type || 'movie';
        const id = target.id || 'tt1300854';
        const season = target.season;
        const episode = target.episode;

        const { src } = await resolveSourcePage({
            baseUrl: this.baseUrl,
            type,
            id,
            season,
            episode,
            userAgent: this.userAgent
        });

        const { origin, config } = await resolvePlayerConfig(src, {
            userAgent: this.userAgent,
            baseUrl: this.baseUrl
        });

        const cookies = new CookieJar();
        if (!config.apiToken) {
            const captcha = await solveSliderCaptcha(config, origin, src, cookies, {
                userAgent: this.userAgent
            });
            if (captcha?.token) {
                config.apiToken = captcha.token;
            }
        }

        if (!config.apiToken) {
            throw new Error('API token missing after CAPTCHA phase');
        }

        const streamData = await fetchEncryptedStreamUrls({
            apiToken: config.apiToken,
            type,
            id,
            season,
            episode,
            origin,
            userAgent: this.userAgent
        });

        const binString = atob(streamData.data.stream_urls);
        const ciphertext = Uint8Array.from(binString, (m) => m.codePointAt(0));
        const decryptedBytes = await decryptLiveStreamUrls(ciphertext, streamData.vs?.wasm_url, streamData);
        const urlText = new TextDecoder('utf-8').decode(decryptedBytes);

        return {
            url: urlText,
            rawDecrypted: decryptedBytes,
            streamData
        };
    }
}

export {
    CookieJar,
    solveSliderCaptcha,
    decryptLiveStreamUrls
};
