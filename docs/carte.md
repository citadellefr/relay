# Carte du code : relay

Un seul binaire Go (`package main`, image `Dockerfile`, version par `-X main.version`) ; architecture et variables : `README.md`.

## Où est X ?

- Environnement, écoutes, câblage : `main.go` (`mustEnv`, `envStr`, `envInt`).
- Plan de contrôle `:7000` (certificat client puis session yamux) : `control.go`, test `TestControlAuthFailure` dans `e2e_test.go`.
- Nom → tunnel : `sni.go` (ClientHello lu sans consommer la connexion), `proxy.go` (en-tête PROXY v2, copie), `registry.go`.
- Locataires : `tenants.go` (`tenants.json`, modèle `tenants.json.example`), rechargé sur SIGHUP.
- Quotas et compteurs : `registry.go`, `health.go` (`/healthz`).
- Échecs d'authentification répétés par IP : `ratelimit.go`.
- Tunnel qui se fige sous un gros envoi : `frames.go`, `sendqueue_linux.go`, `liveness_linux.go` (`*_other.go` : repli hors Linux).
- Journaux sans donnée personnelle : `logging.go`. Redirection `:80` : `redirect.go`.
- Fuzz : `fuzz_test.go`, `testdata/fuzz/`. Bout en bout sur le binaire : `e2e_test.go`.

## Tester vite

Le module est hors du `go.work` de la racine : `GOWORK=off`.

    GOWORK=off go test -timeout 5m -run 'TestPeekClientHello|TestTenantFromSNI' . > /data/tmp/j.log 2>&1; tail -n 40 /data/tmp/j.log

Bout en bout : `-run TestEndToEnd .` ; course : `GOWORK=off go test -race .` en arrière-plan.
