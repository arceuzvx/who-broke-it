/**
 * API client for Who Broke It backend
 * Connects frontend to the FastAPI backend with JWT authentication
 */

const API_BASE_URL = import.meta.env.VITE_API_URL || "http://localhost:8000";

// Auth types
export interface LoginRequest {
  user_id: string;
  password: string;
}

export interface RegisterRequest {
  user_id: string;
  password: string;
}

export interface AuthResponse {
  access_token: string;
  token_type: string;
  user_id: string;
}

// Case types
export interface CreateCaseRequest {
  title: string;
  description?: string;
}

export interface Case {
  id: string;
  title: string;
  description?: string;
  status: string;
  created_at: string;
  owner_id: string;
}

// Evidence types
export interface EvidenceUploadResponse {
  id: string;
  source_id: string;
  sha256: string;
  ingested_at: string;
}

// Investigation types
export interface InvestigateResponse {
  case_id: string;
  status: string;
  findings?: Finding[];
  evidence_count: number;
}

// Attack path types (GET /cases/{id}/attack-path)
export interface AttackPathEvent {
  event_id: number;
  event_type: string;
  timestamp: string | null;
  summary: string;
  entity_count: number;
}

export interface AttackPathNode {
  node_id: number;
  node_type: string;
  name: string;
  event_ids: number[];
}

export interface AttackPathGap {
  type: string;
  between_events?: number[];
  between_nodes?: number[];
  description: string;
}

export interface AttackTechnique {
  technique_id: string;
  name: string;
  tactic: string;
  event_id: number;
}

export interface AttackPathResponse {
  case_id: number;
  path_events: AttackPathEvent[];
  path_nodes: AttackPathNode[];
  gaps: AttackPathGap[];
  techniques: AttackTechnique[];
  chain_length: number;
  gap_count: number;
}

export interface Finding {
  id: string;
  title: string;
  description: string;
  classification: string;
  confidence: string;
  supporting: string[];
  missing: string[];
}

// Chat types
export interface ChatMessage {
  role: "user" | "assistant";
  content: string;
  citations?: string[];
}

export interface ChatResponse {
  response: string;
  citations?: string[];
}

/**
 * Get stored JWT token
 */
export function getToken(): string | null {
  return localStorage.getItem("jwt_token");
}

/**
 * Store JWT token
 */
export function setToken(token: string): void {
  localStorage.setItem("jwt_token", token);
}

/**
 * Remove JWT token (logout)
 */
export function clearToken(): void {
  localStorage.removeItem("jwt_token");
}

/**
 * Get auth headers for API requests
 */
function getAuthHeaders(): HeadersInit {
  const token = getToken();
  return {
    "Content-Type": "application/json",
    ...(token ? { Authorization: `Bearer ${token}` } : {}),
  };
}

/**
 * Handle API errors
 */
async function handleResponse<T>(response: Response): Promise<T> {
  if (!response.ok) {
    const error = await response.json().catch(() => ({ detail: "Request failed" }));
    throw new Error(error.detail || `HTTP ${response.status}`);
  }
  return response.json();
}

/**
 * Register a new user
 */
export async function register(user_id: string, password: string): Promise<AuthResponse> {
  const response = await fetch(`${API_BASE_URL}/auth/register`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ user_id, password }),
  });
  const data = await handleResponse<AuthResponse>(response);
  if (data.access_token) {
    setToken(data.access_token);
  }
  return data;
}

/**
 * Login with user_id and password
 */
export async function login(user_id: string, password: string): Promise<AuthResponse> {
  const response = await fetch(`${API_BASE_URL}/auth/login`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ user_id, password }),
  });
  const data = await handleResponse<AuthResponse>(response);
  if (data.access_token) {
    setToken(data.access_token);
  }
  return data;
}

/**
 * Get current user info
 */
export async function getCurrentUser(): Promise<{ user_id: string; is_authenticated: boolean }> {
  const response = await fetch(`${API_BASE_URL}/auth/me`, {
    headers: getAuthHeaders(),
  });
  return handleResponse(response);
}

/**
 * Logout user
 */
export function logout(): void {
  clearToken();
}

/**
 * Create a new investigation case
 */
export async function createCase(title: string, description?: string): Promise<Case> {
  const response = await fetch(`${API_BASE_URL}/cases/`, {
    method: "POST",
    headers: getAuthHeaders(),
    body: JSON.stringify({ title, description }),
  });
  return handleResponse<Case>(response);
}

/**
 * Get all cases for current user
 */
export async function getCases(): Promise<Case[]> {
  const response = await fetch(`${API_BASE_URL}/cases/`, {
    headers: getAuthHeaders(),
  });
  return handleResponse<Case[]>(response);
}

/**
 * Get a specific case by ID
 */
export async function getCase(caseId: string): Promise<Case> {
  const response = await fetch(`${API_BASE_URL}/cases/${caseId}`, {
    headers: getAuthHeaders(),
  });
  return handleResponse<Case>(response);
}

/**
 * Upload evidence file to a case
 */
export async function uploadEvidence(caseId: string, file: File): Promise<EvidenceUploadResponse> {
  const formData = new FormData();
  formData.append("file", file);

  const token = getToken();
  const response = await fetch(`${API_BASE_URL}/cases/${caseId}/evidence`, {
    method: "POST",
    headers: {
      ...(token ? { Authorization: `Bearer ${token}` } : {}),
    },
    body: formData,
  });
  return handleResponse<EvidenceUploadResponse>(response);
}

/**
 * Get evidence for a case
 */
export async function getEvidence(caseId: string): Promise<any[]> {
  const response = await fetch(`${API_BASE_URL}/cases/${caseId}/evidence`, {
    headers: getAuthHeaders(),
  });
  return handleResponse<any[]>(response);
}

/**
 * Start investigation on a case
 */
export async function investigate(caseId: string): Promise<InvestigateResponse> {
  const response = await fetch(`${API_BASE_URL}/cases/${caseId}/investigate`, {
    method: "POST",
    headers: getAuthHeaders(),
  });
  return handleResponse<InvestigateResponse>(response);
}

/**
 * Get investigation findings
 */
export async function getFindings(caseId: string): Promise<Finding[]> {
  const response = await fetch(`${API_BASE_URL}/cases/${caseId}/findings`, {
    headers: getAuthHeaders(),
  });
  return handleResponse<Finding[]>(response);
}

// Verifier findings for a case (GET /cases/{id}/findings returns {case_id, findings, total})
export interface CaseFinding {
  finding_id?: number | string;
  claim_type?: string;
  status?: string;
  verdict?: string;
  finding_text?: string;
  statement?: string;
  support_score?: number;
  evidence_citations?: Array<number | string>;
  evidence_ids?: Array<number | string>;
  alternatives?: string[];
  verifier_reason?: string;
}

export interface CaseFindingsResponse {
  case_id: number | string;
  findings: CaseFinding[];
  total?: number;
}

/**
 * Get verifier findings for a case
 */
export async function getCaseFindings(caseId: string): Promise<CaseFindingsResponse> {
  const response = await fetch(`${API_BASE_URL}/cases/${caseId}/findings`, {
    headers: getAuthHeaders(),
  });
  return handleResponse<CaseFindingsResponse>(response);
}

/**
 * Get the reconstructed attack path for a case.
 * Returns an empty chain (chain_length 0) when no correlations exist yet.
 */
export async function getAttackPath(caseId: string): Promise<AttackPathResponse> {
  const response = await fetch(`${API_BASE_URL}/cases/${caseId}/attack-path`, {
    headers: getAuthHeaders(),
  });
  return handleResponse<AttackPathResponse>(response);
}

/**
 * Send a general chat message (not tied to a case).
 */
export async function sendGeneralChatMessage(message: string): Promise<ChatResponse> {
  const response = await fetch(`${API_BASE_URL}/chat/general`, {
    method: "POST",
    headers: getAuthHeaders(),
    body: JSON.stringify({ message }),
  });
  return handleResponse<ChatResponse>(response);
}

/**
 * Send a chat message for a case
 */
export async function sendChatMessage(caseId: string, message: string): Promise<ChatResponse> {
  const response = await fetch(`${API_BASE_URL}/chat/case/${caseId}/message`, {
    method: "POST",
    headers: getAuthHeaders(),
    body: JSON.stringify({ message }),
  });
  return handleResponse<ChatResponse>(response);
}

/**
 * Get chat history for a case
 */
export async function getChatHistory(caseId: string): Promise<ChatMessage[]> {
  const response = await fetch(`${API_BASE_URL}/chat/case/${caseId}`, {
    headers: getAuthHeaders(),
  });
  return handleResponse<ChatMessage[]>(response);
}

/**
 * Get general chat history
 */
export async function getGeneralChatHistory(): Promise<ChatMessage[]> {
  const response = await fetch(`${API_BASE_URL}/chat/general`, {
    headers: getAuthHeaders(),
  });
  return handleResponse<ChatMessage[]>(response);
}

/**
 * Submit human review for a finding
 */
export async function reviewFinding(
  findingId: string,
  status: "accepted" | "rejected" | "needs_investigation",
  comment?: string,
): Promise<any> {
  const response = await fetch(`${API_BASE_URL}/findings/${findingId}/review`, {
    method: "POST",
    headers: getAuthHeaders(),
    body: JSON.stringify({ status, comment }),
  });
  return handleResponse(response);
}

/**
 * Get report for a case
 */
export async function getReport(caseId: string): Promise<any> {
  const response = await fetch(`${API_BASE_URL}/cases/${caseId}/report`, {
    headers: getAuthHeaders(),
  });
  return handleResponse(response);
}

/**
 * Delete a case
 */
export async function deleteCase(caseId: string, reason: string, authorizedBy: string): Promise<any> {
  const response = await fetch(`${API_BASE_URL}/cases/${caseId}`, {
    method: "DELETE",
    headers: getAuthHeaders(),
    body: JSON.stringify({ reason, authorized_by: authorizedBy }),
  });
  return handleResponse(response);
}
