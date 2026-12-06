// The mock core's device answers (test/device-answers.ts) with the app's own client matcher.
import { clientEntryFor, configuredSelection } from "@/features/devices/protection";
import { deviceAnswers } from "./device-answers";

export const { configuredFor, withConfigured, protectionAnswer, reachAnswer } = deviceAnswers(clientEntryFor, configuredSelection);
