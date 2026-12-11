export class CookieJar {
    constructor() {
        this.cookies = new Map();
    }

    update(response) {
        if (!response || !response.headers) return;
        const setCookie = typeof response.headers.getSetCookie === 'function'
            ? response.headers.getSetCookie()
            : (response.headers.get('set-cookie') || '').split(/,(?=[^;,]+=)/);
        for (const entry of setCookie) {
            const pair = entry.split(';', 1)[0];
            const separator = pair.indexOf('=');
            if (separator <= 0) continue;
            const name = pair.slice(0, separator).trim();
            const value = pair.slice(separator + 1).trim();
            this.cookies.set(name, value);
        }
    }

    header() {
        return Array.from(this.cookies, ([name, value]) => `${name}=${value}`).join('; ');
    }
}
