/** The validation profiles (Go's validate.Profile*), with what each changes, as Go's validate.Rules decides it. */
export const profiles = [
  {
    value: "lenient",
    label: "Lenient",
    hint: "Only problems with the signature itself count: a missing timestamp or revocation answer, or an untrusted timestamp authority, is noted without needing review.",
  },
  { value: "", label: "Standard", hint: "The usual checks: an untrusted certificate or timestamp authority needs review; a missing timestamp or revocation answer is noted." },
  {
    value: "eidas-strict",
    label: "eIDAS strict",
    hint: "For qualified signatures: an untrusted certificate is invalid, and a missing timestamp, revocation answer or qualification (QES or QESeal) needs review.",
  },
];

/** A profile's name, Standard for any it does not know. */
export const profileName = (value: string) => (profiles.find((p) => p.value === value) ?? profiles[1]).label;
