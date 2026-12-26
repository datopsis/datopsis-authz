# Diagrams

- [identity-vs-authorization.svg](identity-vs-authorization.svg): how the identity
  provider (Rauthy) and this authorization service split one query between them.
  The IdP answers "who are you?" at login; authorization answers "may you do
  this?" on every request.
- [platform-identity-and-authorization.svg](platform-identity-and-authorization.svg):
  the platform layers. Callers, identity (Rauthy, standard OpenID Connect), this
  service (decision point, policy and grant store, audit log, token broker,
  per-engine enforcement adapters), and the engines and data it protects.

Update these whenever a change alters the architecture they show.
