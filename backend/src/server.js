require("dotenv").config();

const express = require("express");
const app = express();
const PORT = process.env.PORT || 3000;

app.use(express.json());

app.get("/", (req, res) => {
    res.send("PhishAnalyzer AI API is running");
});

const healthRoutes = require("./routes/health.routes");
const urlRoutes = require("./routes/url.routes");

app.use("/api", healthRoutes);
app.use("/api", urlRoutes);


app.listen(PORT, () => {
    console.log(`Server running on port ${PORT}`);
});

