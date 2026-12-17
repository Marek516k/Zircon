function normalizeServerUrl(value) {
    const serverUrl = value.trim().replace(/\/+$/, "");
    let parsedUrl;

    try {
        parsedUrl = new URL(serverUrl);
    } catch (error) {
        throw new Error("Enter a valid chat server URL.");
    }

    if (parsedUrl.protocol !== "http:" && parsedUrl.protocol !== "https:") {
        throw new Error("The chat server URL must start with http:// or https://.");
    }

    const hostname = parsedUrl.hostname.toLowerCase();
    const isLoopbackHost =
        hostname === "localhost" ||
        hostname === "127.0.0.1" ||
        hostname === "[::1]";
    if (parsedUrl.protocol === "http:" && !isLoopbackHost) {
        throw new Error(
            "Use HTTPS for chat servers accessed over a network. HTTP is allowed only for localhost."
        );
    }

    return serverUrl;
}
