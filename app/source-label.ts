const sourceNames: Record<string, string> = {
  safebet_onjn_snapshot: "SafeBet.ai · ONJN snapshot",
  urlscan: "urlscan · Domains",
  cert_polska: "CERT Polska",
  phishtank: "PhishTank",
  certificate_transparency: "Certificate Transparency",
  saved_domains: "Saved public domains",
  live_ct: "Live CT · Let’s Encrypt",
  visual_similarity: "Visual similarity · urlscan",
  wayback: "Page history · Wayback Machine",
  screenshot_review: "Screenshot evidence",
  page_history: "Page history · urlscan",
  hosted_ct: "Historical CT · crt.live",
  daily_ct: "Daily CT · CertStream",
  newly_detected: "DNSniffer · Daily domains",
  urlscan_titles: "urlscan · Page titles",
};

export function sourceLabel(source: string) {
  return sourceNames[source] ?? source.replaceAll("_", " ");
}
