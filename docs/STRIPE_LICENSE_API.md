# Contrat API Licences — Suite Koko (Site officiel + Stripe)

Ce contrat s'applique de manière identique à tous les plugins de la gamme (`KokoKit`, `KokoKeys`, `KokoMix`, `KokoKomp`, `KokoDrive`, `KokoVerb`).

## 1. Flux d'achat (Stripe → Serveur)

1. Le client achète un plugin sur le site officiel via **Stripe Checkout**.
2. Le webhook Stripe `checkout.session.completed` appelle ton backend :
   - Génère une clé de licence unique (`KOKO-XXXX-XXXX-XXXX`).
   - Enregistre `(licenseKey, product, email, maxActivations = 3, revoked = false)` en base.
   - Envoie la clé au client par email + l'affiche dans son espace client.

## 2. Activation machine (`POST /api/v1/licenses/activate`)

**Requête envoyée par le plugin :**
```json
{
  "product": "KokoKit",
  "licenseKey": "KOKO-XXXX-XXXX-XXXX",
  "machineHash": "<sha256 hex 64 caractères>"
}
```

**Réponse signée retournée par ton serveur (enregistrée dans `license.koko`) :**
```json
{
  "product": "KokoKit",
  "licenseKey": "KOKO-XXXX-XXXX-XXXX",
  "email": "client@example.com",
  "machineHash": "<sha256 hex 64 caractères>",
  "issuedAt": 1766590000,
  "expiresAt": 0,
  "signature": "<128 caractères hex Ed25519>"
}
```

- `expiresAt = 0` signifie **licence perpétuelle** (sinon timestamp Unix d'expiration pour abonnement / essai).
- **Message canonique exact signé en Ed25519 côté serveur :**
  ```text
  KokoLicenseV1
  <product>
  <licenseKey>
  <email>
  <machineHash>
  <issuedAt>
  <expiresAt>
  ```
- **Sécurité :** la clé privée Ed25519 reste **strictement sur le serveur** (variable d'environnement sécurisée). Seule la clé publique (32 octets / 64 caractères hex) est compilée dans chaque plugin (`LicenseClient::kPublicKeyHex`).

## 3. Désactivation machine (`POST /api/v1/licenses/deactivate`)

Permet au client de libérer l'une de ses 3 activations depuis le plugin ou son espace client web avant de changer d'ordinateur.
