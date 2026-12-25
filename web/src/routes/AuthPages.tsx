import { zodResolver } from "@hookform/resolvers/zod";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { useForm } from "react-hook-form";
import { Link, useNavigate } from "react-router-dom";
import { z } from "zod";
import { AppShell } from "../components/AppShell";
import { formatApiError, loginAccount, registerAccount } from "../lib/api";

const authSchema = z.object({
  email: z.string().trim().min(3, "Enter your email address.").email("Enter a valid email address."),
  password: z.string().min(12, "Password must be at least 12 characters.").max(128, "Password is too long."),
});

type AuthFormValues = z.infer<typeof authSchema>;

function AuthForm({ mode }: { mode: "login" | "register" }) {
  const isRegister = mode === "register";
  const navigate = useNavigate();
  const queryClient = useQueryClient();

  const {
    register,
    handleSubmit,
    formState: { errors },
  } = useForm<AuthFormValues>({
    resolver: zodResolver(authSchema),
    defaultValues: { email: "", password: "" },
  });

  const mutation = useMutation({
    mutationFn: (values: AuthFormValues) =>
      isRegister ? registerAccount(values.email, values.password) : loginAccount(values.email, values.password),
    onSuccess: (data) => {
      queryClient.setQueryData(["me"], data.user);
      queryClient.invalidateQueries({ queryKey: ["scans"] });
      navigate("/scans");
    },
  });

  return (
    <AppShell>
      <section className="mx-auto max-w-md rounded-xl border border-border bg-surface p-5 sm:p-7">
        <p className="eyebrow">{isRegister ? "New local account" : "Welcome back"}</p>
        <h1 className="mt-2 font-serif text-3xl font-semibold">
          {isRegister ? "Create your account" : "Sign in"}
        </h1>
        <p className="mt-2 text-sm text-muted">
          {isRegister
            ? "Create an account to upload a synthetic source ZIP and review findings."
            : "Sign in with your email and password to view your scans."}
        </p>

        {mutation.isError ? (
          <div className="notice notice-warning mt-4 text-sm" role="alert">
            {formatApiError(mutation.error)}
          </div>
        ) : null}

        <form className="mt-5 grid gap-4" onSubmit={handleSubmit((values) => mutation.mutate(values))} noValidate>
          <div className="grid gap-1">
            <label className="field-label text-sm" htmlFor="auth-email">
              Email address
            </label>
            <input
              id="auth-email"
              type="email"
              autoComplete="email"
              className="field"
              aria-invalid={Boolean(errors.email)}
              aria-describedby={errors.email ? "auth-email-error" : undefined}
              {...register("email")}
            />
            {errors.email ? (
              <p id="auth-email-error" className="text-sm text-danger" role="alert">
                {errors.email.message}
              </p>
            ) : null}
          </div>

          <div className="grid gap-1">
            <label className="field-label text-sm" htmlFor="auth-password">
              Password
            </label>
            <input
              id="auth-password"
              type="password"
              autoComplete={isRegister ? "new-password" : "current-password"}
              className="field"
              aria-invalid={Boolean(errors.password)}
              aria-describedby={errors.password ? "auth-password-error" : "auth-password-hint"}
              {...register("password")}
            />
            <p id="auth-password-hint" className="text-xs text-muted">
              Minimum 12 characters.
            </p>
            {errors.password ? (
              <p id="auth-password-error" className="text-sm text-danger" role="alert">
                {errors.password.message}
              </p>
            ) : null}
          </div>

          <button type="submit" className="button button-primary w-full" disabled={mutation.isPending}>
            {mutation.isPending
              ? isRegister
                ? "Creating account…"
                : "Signing in…"
              : isRegister
                ? "Create account"
                : "Sign in"}
          </button>
        </form>

        <p className="mt-5 text-sm text-muted">
          {isRegister ? (
            <>
              Already have an account?{" "}
              <Link className="focus-ring underline" to="/login">
                Sign in
              </Link>
            </>
          ) : (
            <>
              Need an account?{" "}
              <Link className="focus-ring underline" to="/register">
                Create one
              </Link>
            </>
          )}
        </p>
      </section>
    </AppShell>
  );
}

export function LoginPage() {
  return <AuthForm mode="login" />;
}

export function RegisterPage() {
  return <AuthForm mode="register" />;
}
