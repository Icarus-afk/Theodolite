import { Avatar as AvatarRoot, AvatarFallback, AvatarImage } from "@/components/ui/avatar";
import { cn, initials } from "@/lib/utils";

/** Profile photo when set, otherwise colored initials. */
export function ProfileAvatar({
  name,
  color,
  photoUrl,
  size = "md",
  className,
}: {
  name: string;
  color?: string;
  photoUrl?: string | null;
  size?: "sm" | "md" | "lg";
  className?: string;
}) {
  const dims =
    size === "sm" ? "h-6 w-6 text-[10px]" : size === "lg" ? "h-10 w-10 text-sm" : "h-8 w-8 text-xs";
  return (
    <AvatarRoot className={cn(dims, className)} aria-hidden="true">
      {photoUrl ? <AvatarImage src={photoUrl} alt="" className="object-cover" /> : null}
      <AvatarFallback
        className="font-semibold text-white"
        style={{ backgroundColor: color ?? "#0052CC" }}
      >
        {initials(name)}
      </AvatarFallback>
    </AvatarRoot>
  );
}
