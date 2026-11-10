# Carte du code : relay

## But

Relais public : route à l'octet les connexions TLS (`:443`, selon le SNI) vers le tunnel du serveur privé concerné, sans jamais
terminer le TLS. Les serveurs privés s'y connectent sur `:7000` (mTLS, session yamux) et y gardent un tunnel ouvert.
Un seul binaire Go (`package main`, image `Dockerfile`) ; la configuration passe par l'environnement (`main.go`).

## Arborescence

- `main.go` : environnement, écoutes, câblage ; toute la configuration est ici.
- `control.go` : plan de contrôle `:7000`, authentification par certificat client puis session yamux.
- `proxy.go` : `:443`, SNI → tunnel, en-tête PROXY v2, copie bidirectionnelle.
- `sni.go` : lecture du ClientHello sans consommer la connexion.
- `registry.go` : locataire → session vivante, compteurs, quotas.
- `tenants.go` : `tenants.json` (modèle `tenants.json.example`), rechargé sur SIGHUP et surveillé sur mtime.
- `frames.go` : taille et ordre des trames dans la file d'envoi du tunnel.
- `sendqueue_linux.go`, `liveness_linux.go` : file d'envoi et vivacité du pair par le noyau (`*_other.go` : repli hors Linux).
- `ratelimit.go` : limiteur d'échecs d'authentification par IP.
- `health.go` : `/healthz` local (`127.0.0.1:7001`). `redirect.go` : `:80` → https. `logging.go` : politique de journalisation.
- `*_test.go`, `testdata/fuzz/` : tests ; `e2e_test.go` lance le binaire de bout en bout.

## Où est X ?

- Variables d'environnement : `main.go` (`mustEnv`, `DOMAIN`, `TLS_CERT`, `TENANTS_FILE`, `CONTROL_CLIENT_CA`).
- Authentification d'un serveur privé : `control.go`, test `TestControlAuthFailure` dans `e2e_test.go`.
- Choix du tunnel d'après le nom : `sni.go`, `proxy.go`, `registry.go`.
- Liste des locataires et son rechargement : `tenants.go`, `tenants.json.example`.
- Quotas et compteurs : `registry.go`, `health.go`.
- Échecs d'authentification répétés : `ratelimit.go`.
- Tunnel qui se fige sous un gros envoi : `frames.go`, `sendqueue_linux.go`, `liveness_linux.go`.
- Journaux sans donnée personnelle : `logging.go`, `logging_test.go`.
- Fuzz du ClientHello : `fuzz_test.go`, `testdata/fuzz/`.
- Image : `Dockerfile` (version estampillée par `-X main.version`).

## Construire et tester vite

Aucun `build.zig` ici : `go build .` ou `docker build .`.

Un test ou un paquet (le module est hors du `go.work` de la racine : `GOWORK=off`) :

    GOWORK=off go test -timeout 5m -run 'TestPeekClientHello|TestTenantFromSNI' . > /data/tmp/j.log 2>&1; tail -n 40 /data/tmp/j.log

- Durée mesurée (cache chaud) : 1 s pour ces deux tests.
- Pas de Redis ni de Postgres : aucun piège de base partagée.
- Bout en bout : `-run TestEndToEnd .` ; avec la course : `GOWORK=off go test -race .` en arrière-plan.

## Renvois

`README.md` (architecture, variables, déploiement).
