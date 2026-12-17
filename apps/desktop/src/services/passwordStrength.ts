export interface PasswordStrength {
  score: 0 | 1 | 2 | 3 | 4;
  label: "Too weak" | "Weak" | "Fair" | "Strong" | "Very strong";
  estimatedBits: number;
  feedback: string;
}

export function evaluatePasswordStrength(password: string): PasswordStrength {
  if (!password) {
    return {
      score: 0,
      label: "Too weak",
      estimatedBits: 0,
      feedback: "Enter a passphrase of at least 12 characters.",
    };
  }

  let poolSize = 0;
  if (/[a-z]/.test(password)) poolSize += 26;
  if (/[A-Z]/.test(password)) poolSize += 26;
  if (/[0-9]/.test(password)) poolSize += 10;
  if (/[^a-zA-Z0-9]/.test(password)) poolSize += 32;

  const uniqueChars = new Set(password).size;
  const effectiveLen = Math.min(password.length, uniqueChars * 1.45);
  const rawBits = Math.round(effectiveLen * Math.log2(Math.max(2, poolSize)));

  // Penalize simple repeats or short length
  const penalty = password.length < 10 ? 18 : /(.)\1{2,}/.test(password) ? 12 : 0;
  const estimatedBits = Math.max(0, rawBits - penalty);

  if (password.length < 8 || estimatedBits < 36) {
    return {
      score: 1,
      label: "Weak",
      estimatedBits,
      feedback: "Too short for offline protection. Use 4+ unrelated words or 14+ mixed chars.",
    };
  }
  if (estimatedBits < 56) {
    return {
      score: 2,
      label: "Fair",
      estimatedBits,
      feedback: "Moderate entropy — add length or symbols to resist offline Argon2id guessing.",
    };
  }
  if (estimatedBits < 80) {
    return {
      score: 3,
      label: "Strong",
      estimatedBits,
      feedback: "Strong passphrase suitable for Argon2id Standard protection.",
    };
  }
  return {
    score: 4,
    label: "Very strong",
    estimatedBits,
    feedback: "High entropy passphrase.",
  };
}
