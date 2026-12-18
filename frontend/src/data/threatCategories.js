export const BENIGN_LABEL = "Normal";

export const THREAT_CATEGORIES = [
  {
    label: BENIGN_LABEL,
    shortLabel: "NRM",
    hex: "#2EE6A6",
    iconKey: "benign",
    angle: 0
  },
  {
    label: "DoS/DDoS",
    shortLabel: "DOS",
    hex: "#FF1744",
    iconKey: "dos",
    angle: 51
  },
  {
    label: "PortScan",
    shortLabel: "PSC",
    hex: "#3FA9F5",
    iconKey: "portscan",
    angle: 103
  },
  {
    label: "BruteForce",
    shortLabel: "BRT",
    hex: "#FFB020",
    iconKey: "bruteforce",
    angle: 154
  },
  {
    label: "WebAttack",
    shortLabel: "WEB",
    hex: "#FF6B35",
    iconKey: "webattack",
    angle: 206
  },
  {
    label: "Botnet",
    shortLabel: "BOT",
    hex: "#2E6FE0",
    iconKey: "botnet",
    angle: 257
  },
  {
    label: "Exploit",
    shortLabel: "EXP",
    hex: "#FF1744",
    iconKey: "exploit",
    angle: 309
  }
];
