# notes.json

Every key at the top level is optional. Unknown keys are refused.

```json
{
  "project": "Name shown in the title",
  "reviewer": "Claude",
  "summary": "Two or three short paragraphs. What matters most here, and why. Separate them with a blank line.",
  "annotations": [
    {
      "finding": "CODE-SHELL",
      "assessment": "confirmed",
      "text": "What you saw at the location and why it does or does not matter in this project.",
      "fix": ["Steps specific to this project, if the standard ones are not enough."],
      "sources": [{"title": "Page you opened", "url": "https://..."}]
    }
  ],
  "manual_findings": [
    {
      "title": "Password reset links never expire",
      "severity": "medium",
      "cwe": 613,
      "file": "lib/reset.rb",
      "line": 41,
      "quote": "user = User.find_by(reset_code: params[:code])",
      "how": "Followed the reset code from creation to use and looked for an age check in the model, the route and the mailer.",
      "why": "A link in an old mailbox or proxy log still takes over the account.",
      "fix": ["Store when the code was made and refuse it after 30 minutes.", "Clear it after one use."],
      "verify": "Use a code twice, then use one older than 30 minutes. Both should fail."
    }
  ],
  "gaps": ["No staging address was given, so login and session behaviour was not tested."]
}
```

- `finding` is an ID from `psaudit.sh show`, copied exactly.
- `assessment` is one of:
  - `confirmed`: you opened it and it is real
  - `likely-false-positive`: say what you checked. The finding stays in the report with your view beside it
  - `needs-human`: the answer depends on something you cannot see
  - `context`: background that helps with the fix
- `quote` is at least 8 characters copied from the file, within two lines of `line`. Never quote a secret; quote the variable name.
- A manual finding needs `cwe` or `sources`. Use a CWE number only if you are sure of its meaning. The engine adds its official name, so check that the name fits.
- Write for someone who will act on it. Name the file, the condition and the step.
