const urlService = require("../services/url.service");
const virusTotalService = require("../services/virustotal.service");
const riskService = require("../services/risk.service");

const localAnalyses = new Map();

const analyzeURL = async (req, res) => {
    try {
        const { url } = req.body || {};

        if (!url || typeof url !== "string" || !url.trim()) {
            return res.status(400).json({
                status: "error",
                message: "Please provide a valid URL"
            });
        }

        const cleanURL = url.trim();
        const localResult = urlService.analyzeURL(cleanURL);

        if (localResult.status === "error") {
            return res.status(400).json(localResult);
        }

        let threatIntelligence;

        try {
            const result = await virusTotalService.scanURL(cleanURL);

            threatIntelligence = {
                provider: "VirusTotal",
                status: result.status,
                analysisId: result.analysisId,
                detections: null,
                rawResults: null
            };

            localAnalyses.set(result.analysisId, localResult.data);

        } catch (error) {
            console.error("VirusTotal Error:", error.message);

            threatIntelligence = {
                provider: "VirusTotal",
                status: "unavailable",
                message: "VirusTotal analysis could not be started"
            };
        }

        const riskAnalysis = riskService.calculateRisk(
            localResult.data,
            threatIntelligence
        );

        return res.status(200).json({
            status: "success",
            data: {
                localAnalysis: localResult.data,
                threatIntelligence,
                riskAnalysis
            }
        });

    } catch (error) {
        console.error("URL Controller Error:", error);

        return res.status(500).json({
            status: "error",
            message: "Internal server error"
        });
    }
};

const getVirusTotalAnalysis = async (req, res) => {
    try {
        const { analysisId } = req.params;

        if (!analysisId) {
            return res.status(400).json({
                status: "error",
                message: "Analysis ID is required"
            });
        }

        const result = await virusTotalService.getAnalysis(analysisId);
        const normalizedResult = virusTotalService.normalizeAnalysis(result);

        const localAnalysis = localAnalyses.get(analysisId);

        const riskAnalysis = riskService.calculateRisk(
            localAnalysis,
            normalizedResult
        );

        return res.status(200).json({
            status: "success",
            data: {
                threatIntelligence: normalizedResult,
                riskAnalysis
            }
        });

    } catch (error) {
        console.error("VirusTotal Analysis Error:", error.message);

        return res.status(502).json({
            status: "error",
            message: "Unable to retrieve VirusTotal analysis"
        });
    }
};

module.exports = {
    analyzeURL,
    getVirusTotalAnalysis
};
