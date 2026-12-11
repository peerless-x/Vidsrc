import { VidsrcExtractor } from './index.js';

const corsHeaders = {
    'Access-Control-Allow-Origin': '*',
    'Access-Control-Allow-Methods': 'GET, HEAD, POST, OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type',
};

export default {
    async fetch(request, env, ctx) {
        if (request.method === 'OPTIONS') {
            return new Response(null, { headers: corsHeaders });
        }

        const url = new URL(request.url);

        if (url.pathname === '/' || url.pathname === '/resolve') {
            const id = url.searchParams.get('id') || 'tt1300854';
            const type = url.searchParams.get('type') || 'movie';
            const season = url.searchParams.get('season') || undefined;
            const episode = url.searchParams.get('episode') || undefined;

            try {
                const extractor = new VidsrcExtractor();
                const result = await extractor.extract({ id, type, season, episode });

                return new Response(JSON.stringify({
                    success: true,
                    url: result.url,
                    urls: result.url.split('\n').filter(Boolean)
                }, null, 2), {
                    headers: {
                        'Content-Type': 'application/json',
                        ...corsHeaders
                    }
                });
            } catch (err) {
                return new Response(JSON.stringify({
                    success: false,
                    error: err.message || String(err)
                }, null, 2), {
                    status: 500,
                    headers: {
                        'Content-Type': 'application/json',
                        ...corsHeaders
                    }
                });
            }
        }

        return new Response(JSON.stringify({ error: 'Not Found' }), {
            status: 404,
            headers: { 'Content-Type': 'application/json', ...corsHeaders }
        });
    }
};
