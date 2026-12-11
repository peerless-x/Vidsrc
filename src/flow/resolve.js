export async function resolveSourcePage(options = {}) {
    const {
        baseUrl = 'https://vidsrc.sh',
        type = 'movie',
        id = 'tt1300854',
        season,
        episode,
        userAgent = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'
    } = options;

    let srcUrl = `${baseUrl}/vs_src.php?type=${encodeURIComponent(type)}&id=${encodeURIComponent(id)}`;
    if (season) srcUrl += `&season=${encodeURIComponent(season)}`;
    if (episode) srcUrl += `&episode=${encodeURIComponent(episode)}`;

    const srcResp = await fetch(srcUrl, {
        headers: {
            'User-Agent': userAgent,
            'Referer': `${baseUrl}/`
        }
    });

    if (!srcResp.ok) throw new Error(`Source request failed: ${srcResp.status}`);
    const { src } = await srcResp.json();
    if (!src) throw new Error('Source URL missing from API response');

    return { src };
}

export async function resolvePlayerConfig(src, options = {}) {
    const { userAgent = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36', baseUrl = 'https://vidsrc.sh' } = options;
    const landResp = await fetch(src, {
        headers: {
            'User-Agent': userAgent,
            'Referer': `${baseUrl}/`
        }
    });

    if (!landResp.ok) throw new Error(`Landing page request failed: ${landResp.status}`);
    const landHtml = await landResp.text();
    const cfgMatch = landHtml.match(/window\.CFG\s*=\s*(\{[\s\S]*?\});/);
    if (!cfgMatch) throw new Error('Could not find window.CFG');
    const cfg = JSON.parse(cfgMatch[1]);
    const origin = new URL(src).origin;

    const playerResp = await fetch(origin + cfg.playerUrl, {
        headers: {
            'User-Agent': userAgent,
            'Referer': src
        }
    });

    if (!playerResp.ok) throw new Error(`Player request failed: ${playerResp.status}`);
    const playerHtml = await playerResp.text();
    const configMatch = playerHtml.match(/window\.CONFIG\s*=\s*(\{.*?\});/s);
    if (!configMatch) throw new Error('Could not find window.CONFIG');
    const config = JSON.parse(configMatch[1]);

    return { origin, config, cfg };
}
