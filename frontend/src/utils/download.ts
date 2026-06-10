import type { DownloadResponse } from "../services/apiClient";

export function saveDownload(download: DownloadResponse, fallbackFilename: string): void {
  const url = window.URL.createObjectURL(download.blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = download.filename || fallbackFilename;
  document.body.appendChild(link);
  link.click();
  link.remove();
  window.URL.revokeObjectURL(url);
}
