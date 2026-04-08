export const BENIGN_LABEL = "Normal";

export const THREAT_CATEGORIES = [
  {
    label: BENIGN_LABEL,
    shortLabel: "BEN",
    hex: "#15803d",
    iconKey: "benign"
  },
  {
    label: "DoS/DDoS",
    shortLabel: "DOS",
    hex: "#dc2626",
    iconKey: "dos"
  },
  {
    label: "PortScan",
    shortLabel: "PSC",
    hex: "#2563eb",
    iconKey: "portscan"
  },
  {
    label: "BruteForce",
    shortLabel: "BRT",
    hex: "#d97706",
    iconKey: "bruteforce"
  },
  {
    label: "WebAttack",
    shortLabel: "WEB",
    hex: "#0f766e",
    iconKey: "webattack"
  },
  {
    label: "Botnet",
    shortLabel: "BOT",
    hex: "#ea580c",
    iconKey: "botnet"
  },
  {
    label: "Exploit",
    shortLabel: "EXP",
    hex: "#be123c",
    iconKey: "exploit"
  }
];
