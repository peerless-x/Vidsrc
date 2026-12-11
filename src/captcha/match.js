export function matchTemplate(background, piece) {
    let bestX = 0;
    let bestScore = -Infinity;
    const stripY = 0;

    for (let y = 0; y <= background.height - piece.height; y++) {
        for (let x = 0; x <= background.width - piece.width; x++) {
            let pieceMean = 0;
            let bgMean = 0;
            let count = 0;

            for (let py = stripY; py < piece.height; py += 2) {
                for (let px = stripY; px < piece.width; px += 2) {
                    const pieceValue = piece.data[py * piece.width + px];
                    const bgValue = background.data[(y + py) * background.width + x + px];
                    pieceMean += pieceValue;
                    bgMean += bgValue;
                    count++;
                }
            }

            pieceMean /= count;
            bgMean /= count;
            let covariance = 0;
            let pieceVariance = 0;
            let bgVariance = 0;

            for (let py = stripY; py < piece.height; py += 2) {
                for (let px = stripY; px < piece.width; px += 2) {
                    const pieceDelta = piece.data[py * piece.width + px] - pieceMean;
                    const bgDelta = background.data[(y + py) * background.width + x + px] - bgMean;
                    covariance += pieceDelta * bgDelta;
                    pieceVariance += pieceDelta * pieceDelta;
                    bgVariance += bgDelta * bgDelta;
                }
            }

            const score = covariance / Math.sqrt(pieceVariance * bgVariance + 1e-12);
            if (score > bestScore) {
                bestScore = score;
                bestX = x;
            }
        }
    }

    return { x: bestX, score: bestScore };
}
