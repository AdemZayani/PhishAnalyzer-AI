const express = require("express");

const router = express.Router();

router.get("/health", (req, res) => {
    res.status(200).json({
        status: "success",
        message: "PhishAnalyzer AI API is running",
        timestamp: new Date()
    });
});

module.exports = router;