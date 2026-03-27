export const BENIGN_LABEL = "Normal";

export const THREAT_CATEGORIES = [
  {
    label: BENIGN_LABEL,
    shortLabel: "BEN",
    hex: "#00d2ff",
    iconKey: "benign"
  },
  {
    label: "DoS/DDoS",
    shortLabel: "DOS",
    hex: "#ff4d6d",
    iconKey: "dos"
  },
  {
    label: "PortScan",
    shortLabel: "PSC",
    hex: "#9b5cff",
    iconKey: "portscan"
  },
  {
    label: "BruteForce",
    shortLabel: "BRT",
    hex: "#ffb703",
    iconKey: "bruteforce"
  },
  {
    label: "WebAttack",
    shortLabel: "WEB",
    hex: "#06d6a0",
    iconKey: "webattack"
  },
  {
    label: "Botnet",
    shortLabel: "BOT",
    hex: "#4cc9f0",
    iconKey: "botnet"
  },
  {
    label: "Exploit",
    shortLabel: "EXP",
    hex: "#fb5607",
    iconKey: "exploit"
  }
];
