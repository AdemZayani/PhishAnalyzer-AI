const calculateRisk = (localAnalysis, threatIntelligence) => {
    const localScore = localAnalysis?.riskScore || 0;

    let threatScore = 0;
    let source = "local";

    if (threatIntelligence?.status === "completed") {
        const detections = threatIntelligence.detections || {};

        const malicious = detections.malicious || 0;
        const suspicious = detections.suspicious || 0;

        if (malicious > 0) {
            threatScore = 80;
        } else if (suspicious > 0) {
            threatScore = 35;
        }

        source = "local_and_virustotal";
    }

    const riskScore = Math.max(localScore, threatScore);

    let verdict;

    if (riskScore >= 50) {
        verdict = "high-risk";
    } else if (riskScore >= 20) {
        verdict = "suspicious";
    } else {
        verdict = "low-risk";
    }

    return {
        riskScore,
        verdict,
        source
    };
};

module.exports = {
    calculateRisk
};
