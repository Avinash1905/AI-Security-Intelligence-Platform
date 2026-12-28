import type {
  AlertRecord,
  AlertStatus,
  AlertSummary,
  AppSecFinding,
  ComplianceScorecard,
  FindingStatus,
  IOCRecord,
} from "./types";

const DEFAULT_BASE_URL = "http://127.0.0.1:8000";

export class ApiError extends Error {
  readonly status: number;

  constructor(message: string, status: number) {
    super(message);
    this.name = "ApiError";
    this.status = status;
  }
}

export class AisipApiClient {
  private readonly baseUrl: string;
  private readonly apiKey?: string;

  constructor(baseUrl: string = DEFAULT_BASE_URL, apiKey?: string) {
    this.baseUrl = baseUrl.replace(/\/+$/, "");
    this.apiKey = apiKey;
  }

  private async request<T>(path: string, init: RequestInit = {}): Promise<T> {
    const headers: Record<string, string> = {
      Accept: "application/json",
      "Content-Type": "application/json",
      ...(init.headers as Record<string, string> | undefined),
    };
    if (this.apiKey) {
      headers["X-API-Key"] = this.apiKey;
    }
    const response = await fetch(`${this.baseUrl}${path}`, {
      ...init,
      headers,
    });
    if (!response.ok) {
      const detail = await response.text().catch(() => response.statusText);
      throw new ApiError(`API ${response.status}: ${detail}`, response.status);
    }
    return (await response.json()) as T;
  }

  async fetchAlerts(limit = 50): Promise<{ items: AlertRecord[]; total: number }> {
    return this.request(`/api/v1/alerts?limit=${encodeURIComponent(String(limit))}`);
  }

  async fetchAlertSummary(): Promise<AlertSummary> {
    return this.request("/api/v1/alerts/summary");
  }

  async updateAlertStatus(alertId: string, status: AlertStatus): Promise<AlertRecord> {
    return this.request(`/api/v1/alerts/${encodeURIComponent(alertId)}`, {
      method: "PATCH",
      body: JSON.stringify({ status }),
    });
  }

  async fetchIocs(minConfidence = 0): Promise<IOCRecord[]> {
    return this.request(
      `/api/v1/iocs?min_confidence=${encodeURIComponent(String(minConfidence))}`,
    );
  }

  async lookupIoc(value: string): Promise<{ matched: boolean; matches: IOCRecord[] }> {
    return this.request(`/api/v1/iocs/lookup?value=${encodeURIComponent(value)}`);
  }

  async fetchFindings(): Promise<AppSecFinding[]> {
    return this.request("/api/v1/findings");
  }

  async updateFindingStatus(findingId: string, status: FindingStatus): Promise<AppSecFinding> {
    return this.request(`/api/v1/findings/${encodeURIComponent(findingId)}`, {
      method: "PATCH",
      body: JSON.stringify({ status }),
    });
  }

  async fetchCompliance(): Promise<{ scorecards: ComplianceScorecard[] }> {
    return this.request("/api/v1/compliance");
  }
}

export const defaultApiClient = new AisipApiClient();
