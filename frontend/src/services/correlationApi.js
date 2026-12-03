import { resilientFetch } from "../services/resilience";

import { API_URL as CORRELATION_API_URL } from "../config/api";

function getAuthHeaders() {
  const token = localStorage.getItem("cybertrace_token");

  if (!token) {
    throw new Error("Please log in to access threat correlations.");
  }

  return {
    Authorization: `Bearer ${token}`,
    "Content-Type": "application/json",
  };
}

export async function getCorrelations() {
  const response = await resilientFetch(
    `${CORRELATION_API_URL}/api/correlations/`,
    {
      method: "GET",
      headers: getAuthHeaders(),
    }
  );

  if (!response.ok) {
    throw new Error(
      `Could not load threat correlations (${response.status}).`
    );
  }

  return response.json();
}

export async function analyzeCorrelations() {
  const response = await resilientFetch(
    `${CORRELATION_API_URL}/api/correlations/analyze`,
    {
      method: "POST",
      headers: getAuthHeaders(),
    }
  );

  if (!response.ok) {
    throw new Error(
      `Threat correlation analysis failed (${response.status}).`
    );
  }

  return response.json();
}
