import axios from 'axios';

// Same-origin /api/v1 in both modes. No API key here: self-hosted, the
// frontend server's proxy adds it server-side (vite.config.js); in demo mode
// the API requires none (backend/app/dependencies/auth.py).
const client = axios.create({
  baseURL: '/api/v1',
  timeout: 15000,
  headers: {
    'Content-Type': 'application/json',
  },
});

client.interceptors.response.use(
  (response) => response,
  (error) => {
    console.error("API Error:", error.response?.data || error.message);
    return Promise.reject(error);
  }
);

export default client;
