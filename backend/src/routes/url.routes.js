
const express = require("express");
const router = express.Router();

const {
    analyzeURL,
    getVirusTotalAnalysis
} = require("../controllers/url.controller");

router.post("/analyze/url", analyzeURL);

router.get("/analyze/url/virustotal/:analysisId", getVirusTotalAnalysis);

module.exports = router;
