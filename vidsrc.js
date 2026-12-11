import { VidsrcExtractor } from './src/index.js';

async function main() {
    const args = process.argv.slice(2);
    let type = 'movie';
    let id = 'tt1300854';
    let season;
    let episode;

    for (let i = 0; i < args.length; i++) {
        if (args[i] === '--type' && args[i + 1]) type = args[++i];
        else if (args[i] === '--id' && args[i + 1]) id = args[++i];
        else if (args[i] === '--season' && args[i + 1]) season = args[++i];
        else if (args[i] === '--episode' && args[i + 1]) episode = args[++i];
    }

    const extractor = new VidsrcExtractor();
    const result = await extractor.extract({ type, id, season, episode });
    console.log('Decrypted URL:\n', result.url);
}

main().catch((error) => {
    console.error(error.message);
    process.exitCode = 1;
});
