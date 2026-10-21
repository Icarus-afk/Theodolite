import { useState, type FormEvent } from "react";
import { Loader2, Lock } from "lucide-react";

import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { useApp } from "@/context/AppContext";
import { toApiError } from "@/lib/api/types";
import { ProfileAvatar } from "@/components/patterns/Avatar";

/**
 * Master-password lock screen. Shown when the active profile has a password
 * and its session is locked. Honest scope: application-level protection on a
 * shared machine — not disk encryption (stated in Settings too).
 */
export function LockScreen() {
  const app = useApp();
  const profile = app.activeProfile;
  const [password, setPassword] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  if (!profile) return null;

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const ok = await app.unlockWithPassword(password);
      if (!ok) {
        setError("Incorrect password. Try again.");
        setPassword("");
      }
    } catch (err) {
      setError(toApiError(err).message);
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="flex min-h-screen items-center justify-center bg-muted/40 p-4">
      <Card className="w-full max-w-sm">
        <CardHeader className="items-center text-center">
          <img src="/icon.png" alt="Theodolite" className="mb-2 h-14 w-14 rounded-xl shadow-sm" />
          <div className="mb-1">
            <ProfileAvatar
              name={profile.name}
              color={profile.avatarColor}
              photoUrl={profile.avatarUrl}
              size="lg"
            />
          </div>
          <CardTitle className="text-xl">{profile.name}</CardTitle>
          <CardDescription>
            This profile is password-protected. Enter its master password to continue.
          </CardDescription>
        </CardHeader>
        <CardContent>
          <form onSubmit={(e) => void handleSubmit(e)} className="space-y-4">
            <div className="space-y-2">
              <Label htmlFor="lock-password">Master password</Label>
              <Input
                id="lock-password"
                type="password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                autoFocus
                autoComplete="current-password"
                aria-describedby={error ? "lock-error" : "lock-hint"}
              />
              <p id="lock-hint" className="text-xs text-muted-foreground">
                Protects this profile inside Theodolite. It does not encrypt the
                database file itself.
              </p>
            </div>
            {error ? (
              <p id="lock-error" className="flex items-center gap-1.5 text-sm text-destructive" role="alert">
                <Lock className="h-3.5 w-3.5" aria-hidden /> {error}
              </p>
            ) : null}
            <Button type="submit" className="w-full" disabled={busy || !password}>
              {busy ? <Loader2 className="h-4 w-4 animate-spin" aria-hidden /> : <Lock className="h-4 w-4" aria-hidden />}
              {busy ? "Unlocking…" : "Unlock profile"}
            </Button>
            <p className="text-center text-xs text-muted-foreground">
              Forgot it? There is no recovery — the hash cannot be reversed.
              Remove the profile from Settings is not possible while locked;
              use another profile or reinstall data from backup.
            </p>
          </form>
        </CardContent>
      </Card>
    </div>
  );
}
