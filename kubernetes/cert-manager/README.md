# cert-manager ClusterIssuers

Let's Encrypt staging and production ClusterIssuers for cert-manager, with
HTTP-01 as the default solver and DNS-01 (Route53) as a per-Certificate opt-in.
Includes Prometheus alerts that fire when a renewal breaks, weeks before the
certificate actually expires.

```
clusterissuer-letsencrypt-staging.yaml   ACME staging, use first
clusterissuer-letsencrypt-prod.yaml      ACME production, same solvers
kustomization.yaml                       applies both issuers
cert-manager-alerts.rules.yml            Prometheus rules
examples/certificate-wildcard.yaml       wildcard + apex via DNS-01
examples/ingress.yaml                    ingress-shim via HTTP-01
```

## Solver routing

cert-manager picks the solver whose selector matches the Certificate most
specifically; a solver without a selector is the fallback.

| Certificate | Solver | Why |
|-------------|--------|-----|
| no label (including ones created from Ingress annotations) | HTTP-01, nginx class | needs nothing but a public port 80 |
| label `acme-solver: dns01` | DNS-01, Route53 | wildcards, internal-only hosts, hosts behind a CDN or firewall |

The label is used instead of a `dnsZones` selector on purpose. `dnsZones:
[example.com]` matches every subdomain too, so it would quietly move all
certificates in the zone to DNS-01 and make Route53 a dependency for every
renewal.

## Before applying

1. Replace `platform-team@example.com`, `region`, `hostedZoneID` and
   `ingressClassName` in **both** issuer files. Keep the solvers blocks
   identical; the only intended differences are name, server and account key.
2. Give cert-manager Route53 access without static keys. With IRSA, annotate
   the controller service account (Helm: `serviceAccount.annotations`) with a
   role that has this policy:

   ```json
   {
     "Version": "2012-10-17",
     "Statement": [
       {
         "Effect": "Allow",
         "Action": "route53:GetChange",
         "Resource": "arn:aws:route53:::change/*"
       },
       {
         "Effect": "Allow",
         "Action": ["route53:ChangeResourceRecordSets", "route53:ListResourceRecordSets"],
         "Resource": "arn:aws:route53:::hostedzone/Z0000000000EXAMPLE",
         "Condition": {
           "ForAllValues:StringEquals": {
             "route53:ChangeResourceRecordSetsRecordTypes": ["TXT"]
           }
         }
       }
     ]
   }
   ```

   If you drop `hostedZoneID` from the issuers, also allow
   `route53:ListHostedZonesByName` on `*`.

3. Apply:

   ```bash
   kubectl apply -k kubernetes/cert-manager
   kubectl get clusterissuer        # READY should be True for both
   ```

## Rollout

Issue every new certificate from `letsencrypt-staging` first. Once it reaches
Ready, switch `issuerRef.name` (or the `cert-manager.io/cluster-issuer`
annotation) to `letsencrypt-prod` and delete the staging TLS secret so it is
reissued straight away. Failed validations against production count toward
Let's Encrypt rate limits; failed ones against staging do not matter.

Debug a stuck certificate top-down:

```bash
kubectl describe certificate -n web app-example-com-tls
kubectl get certificaterequest,order,challenge -n web
kubectl describe challenge -n web      # the actual ACME error is here
```

## Alerts

`cert-manager-alerts.rules.yml` uses cert-manager's own
`certmanager_certificate_renewal_timestamp_seconds` rather than a fixed
days-left threshold, so the same rules work for 90-day public certificates and
short-lived internal ones.

| Alert | Fires when |
|-------|-----------|
| CertManagerAbsent | controller not scraped for 10m |
| CertManagerCertificateNotReady | Ready condition not True for 15m |
| CertManagerRenewalOverdue | renewal time passed over an hour ago and nothing was reissued |
| CertManagerCertificateExpiringSoon | renewal failing and under 7 days left |
| CertManagerCertificateExpired | already expired |
| CertManagerACMERateLimited | any 429 from the ACME server in the last hour |

An expired certificate also trips the overdue and expiring alerts; inhibit
those on `CertManagerCertificateExpired` in Alertmanager if the duplicates bother you.

```bash
promtool check rules kubernetes/cert-manager/cert-manager-alerts.rules.yml
```

## Requirements

- cert-manager 1.12+ (for `ingressClassName` on the HTTP-01 solver)
- Prometheus metrics enabled on the controller (on by default)
