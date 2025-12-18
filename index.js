const express = require("express");

const app = express();

// Trust proxy so Express respects X-Forwarded-* (useful behind Cloudflare)
app.set("trust proxy", true);

// Basic body parsers (useful if you test POST/PUT later)
app.use(express.json({ limit: "1mb" }));
app.use(express.urlencoded({ extended: true }));

app.get("/", (req, res) => {
  const socket = req.socket;
  const isTLS = Boolean(socket && socket.encrypted);
  const tlsInfo = (() => {
    try {
      if (!isTLS || typeof socket.getPeerCertificate !== "function") {
        return { encrypted: isTLS };
      }
      const cert = socket.getPeerCertificate();
      const certChain = socket.getPeerCertificate(true);
      const cipher =
        typeof socket.getCipher === "function" ? socket.getCipher() : undefined;
      const protocol =
        typeof socket.getProtocol === "function"
          ? socket.getProtocol()
          : undefined;
      const alpn = socket.alpnProtocol;
      return {
        encrypted: true,
        protocol,
        alpn,
        cipher,
        peerCertificate: cert || null,
        peerCertificateChain: certChain || null,
      };
    } catch (e) {
      return {
        encrypted: isTLS,
        error: String(e && e.message ? e.message : e),
      };
    }
  })();

  const cf = {
    connectingIP: req.headers["cf-connecting-ip"] || null,
    ipCountry: req.headers["cf-ipcountry"] || null,
    ray: req.headers["cf-ray"] || null,
    visitor: req.headers["cf-visitor"] || null,
    worker: req.headers["cf-worker"] || null,
  };

  const forwarded = {
    for: req.headers["x-forwarded-for"] || null,
    proto: req.headers["x-forwarded-proto"] || null,
    host: req.headers["x-forwarded-host"] || null,
    port: req.headers["x-forwarded-port"] || null,
  };

  const network = {
    httpVersion: req.httpVersion,
    protocol: req.protocol,
    secure: req.secure,
    method: req.method,
    url: req.url,
    originalUrl: req.originalUrl,
    hostname: req.hostname,
    subdomains: req.subdomains,
    ip: req.ip,
    ips: req.ips,
    remoteAddress: socket.remoteAddress,
    remotePort: socket.remotePort,
    localAddress: socket.localAddress,
    localPort: socket.localPort,
  };

  const data = {
    timestamp: new Date().toISOString(),
    request: network,
    headers: req.headers,
    rawHeaders: req.rawHeaders,
    query: req.query,
    // Body will be empty for GET; keeping for completeness
    body: req.body,
    cookies: req.headers.cookie || null,
    cloudflare: cf,
    forwarded,
    tls: tlsInfo,
    originHeader: req.get("origin") || null,
    hostHeader: req.get("host") || null,
    userAgent: req.get("user-agent") || null,
  };

  console.log(data);
  res.status(200).json(data);
});

app.listen(8080, () => {
  console.log("Server is running on port 8080");
});
