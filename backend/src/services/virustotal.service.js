const API_URL = "https://www.virustotal.com/api/v3";

const getHeaders = () => {
    const apiKey = process.env.VIRUSTOTAL_API_KEY;

    if (!apiKey) {
        throw new Error("VirusTotal API key is missing");
    }

    return {
        "x-apikey": apiKey,
        "accept": "application/json"
    };
};

const scanURL = async (url) => {
    const body = new URLSearchParams({ url });

    const response = await fetch(`${API_URL}/urls`, {
        method: "POST",
        headers: {
            ...getHeaders(),
            "content-type": "application/x-www-form-urlencoded"
        },
        body
    });

    const result = await response.json();

    if (!response.ok) {
        throw new Error(
            result.error?.message || `VirusTotal API error: ${response.status}`
        );
    }

    if (!result.data?.id) {
        throw new Error("Invalid VirusTotal response");
    }

    return {
        analysisId: result.data.id,
        status: "queued"
    };
};

const getAnalysis = async (analysisId) => {
    const response = await fetch(
        `${API_URL}/analyses/${encodeURIComponent(analysisId)}`,
        {
            method: "GET",
            headers: getHeaders()
        }
    );

    const result = await response.json();

    if (!response.ok) {
        throw new Error(
            result.error?.message || `VirusTotal API error: ${response.status}`
        );
    }

    const attributes = result.data.attributes;

    return {
        analysisId: result.data.id,
        status: attributes.status,
        stats: attributes.stats || null,
        results: attributes.results || null
    };
};

const normalizeAnalysis = (analysis) => {
    const stats = analysis.stats || {};

    return {
        provider: "VirusTotal",
        status: analysis.status,
        analysisId: analysis.analysisId,
        detections: {
            malicious: stats.malicious || 0,
            suspicious: stats.suspicious || 0,
            harmless: stats.harmless || 0,
            undetected: stats.undetected || 0
        },
        rawResults: analysis.results
    };
};

module.exports = {
    scanURL,
    getAnalysis,
    normalizeAnalysis
};
