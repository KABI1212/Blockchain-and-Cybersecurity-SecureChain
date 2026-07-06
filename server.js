import express from "express";
import { createProxyMiddleware } from "http-proxy-middleware";
import path from "path";
import { fileURLToPath } from "url";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const app = express();

const port = Number(process.env.PORT || 5500);
const flaskTarget = process.env.FLASK_TARGET || "http://127.0.0.1:5501";
const reactBuild = path.join(__dirname, "react-app", "build");
const repoRoot = __dirname;

app.use(
  ["/api", "/google-login", "/google-callback", "/logout", "/templates"],
  createProxyMiddleware({ target: flaskTarget, changeOrigin: true })
);

app.use(express.static(reactBuild));
app.use(express.static(repoRoot));

app.get("*", (req, res) => {
  res.sendFile(path.join(repoRoot, "templates", "index.html"));
});

app.listen(port, () => {
  console.log(`Server running on http://127.0.0.1:${port}`);
  console.log(`Proxying API requests to ${flaskTarget}`);
});
