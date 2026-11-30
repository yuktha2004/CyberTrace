const configuredApiUrl = import.meta.env.VITE_API_URL;

export const API_URL = (
    configuredApiUrl || "http://127.0.0.1:8001"
).trim().replace(/\/+$/, "");

export default API_URL;