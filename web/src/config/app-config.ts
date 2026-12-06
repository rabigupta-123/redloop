import { t } from "@/i18n";

import packageJson from "../../package.json";

const currentYear = new Date().getFullYear();

export const APP_CONFIG = {
  name: "RedLoop",
  version: packageJson.version,
  copyright: `© ${currentYear}, RedLoop.`,
  meta: {
    title: t("RedLoop Cybersecurity — Autonomous Pentesting Agent"),
    description: t("RedLoop Cybersecurity Autonomous Pentesting Agent"),
  },
};
