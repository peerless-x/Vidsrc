export async function fetchEncryptedStreamUrls(options = {}) {
    const {
        apiToken,
        type = 'movie',
        id = 'tt1300854',
        season,
        episode,
        origin,
        userAgent = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'
    } = options;

    let streamApiUrl = `https://data.vidsrc.sh/api.php?type=${encodeURIComponent(type)}&imdb=${encodeURIComponent(id)}&stream_urls&api_token=${encodeURIComponent(apiToken)}`;
    if (season) streamApiUrl += `&season=${encodeURIComponent(season)}`;
    if (episode) streamApiUrl += `&episode=${encodeURIComponent(episode)}`;

    const streamResp = await fetch(streamApiUrl, {
        headers: {
            'User-Agent': userAgent,
            'Referer': `${origin}/`
        }
    });

    const json = await streamResp.json();
    if (!streamResp.ok) throw new Error(`Stream API request failed: ${streamResp.status} ${json.error || ''}`.trim());
    if (!json.data?.stream_urls) throw new Error('Encrypted stream URLs missing from API response');

    return json;
}
