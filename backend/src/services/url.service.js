
const net = require("net");

const shortenerDomains = [
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "is.gd",
    "cutt.ly",
    "rebrand.ly",
    "shorturl.at",
    "ow.ly",
    "buff.ly"
];

const suspiciousKeywords = [
    "login",
    "signin",
    "verify",
    "verification",
    "password",
    "account",
    "secure",
    "banking",
    "update",
    "confirm",
    "wallet"
];

const analyzeURL = (url) => {
    try {
        const parsedURL = new URL(url);

        if (!["http:", "https:"].includes(parsedURL.protocol)) {
            return {
                status: "error",
                message: "Only HTTP and HTTPS URLs are supported"
            };
        }

        const hostname = parsedURL.hostname.toLowerCase();
        const fullURL = url.toLowerCase();

        let riskScore = 0;
        const findings = [];

        const cleanHostname = hostname.replace(/^\[|\]$/g, "");
        const isIPAddress = net.isIP(cleanHostname) !== 0;

        if (isIPAddress) {
            riskScore += 25;

            findings.push({
                type: "ip_address",
                message: "URL uses an IP address instead of a domain",
                points: 25
            });
        }

        const hasAtSymbol =
            parsedURL.username !== "" ||
            parsedURL.password !== "";

        if (hasAtSymbol) {
            riskScore += 25;

            findings.push({
                type: "at_symbol",
                message: "URL contains credentials before the hostname",
                points: 25
            });
        }

        const isShortenedURL = shortenerDomains.some(domain =>
            hostname === domain || hostname.endsWith("." + domain)
        );

        if (isShortenedURL) {
            riskScore += 20;

            findings.push({
                type: "shortened_url",
                message: "URL uses a known URL shortening service",
                points: 20
            });
        }

        const matchedKeywords = suspiciousKeywords.filter(keyword =>
            fullURL.includes(keyword)
        );

        if (matchedKeywords.length > 0) {
            const points = Math.min(matchedKeywords.length * 5, 15);

            riskScore += points;

            findings.push({
                type: "suspicious_keywords",
                message: "URL contains suspicious keywords",
                keywords: matchedKeywords,
                points
            });
        }

        if (url.length > 100) {
            riskScore += 10;

            findings.push({
                type: "long_url",
                message: "URL is unusually long",
                points: 10
            });
        }

        const subdomainCount = hostname.split(".").length - 2;

        if (subdomainCount >= 3) {
            riskScore += 15;

            findings.push({
                type: "many_subdomains",
                message: "URL contains an unusually high number of subdomains",
                subdomainCount,
                points: 15
            });
        }

        const isHTTPS = parsedURL.protocol === "https:";

        if (!isHTTPS) {
            riskScore += 10;

            findings.push({
                type: "no_https",
                message: "URL does not use HTTPS",
                points: 10
            });
        }

        riskScore = Math.min(riskScore, 100);

        let verdict;

        if (riskScore >= 50) {
            verdict = "high-risk";
        } else if (riskScore >= 20) {
            verdict = "suspicious";
        } else {
            verdict = "low-risk";
        }

        return {
            status: "success",
            data: {
                originalURL: url,
                protocol: parsedURL.protocol,
                hostname,
                pathname: parsedURL.pathname,
                port: parsedURL.port,
                isHTTPS,
                isIPAddress,
                isShortenedURL,
                subdomainCount,
                riskScore,
                verdict,
                findings
            }
        };

    } catch (error) {
        return {
            status: "error",
            message: "Invalid URL format"
        };
    }
};

module.exports = {
    analyzeURL
};
