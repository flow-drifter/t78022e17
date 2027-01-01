/** The name that one of Picket's own rules is about. */
export const nameOfRule = (rule: string) => (rule.split("^")[0] ?? "").replaceAll("|", "");
