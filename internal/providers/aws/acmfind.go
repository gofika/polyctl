package aws

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/config"
	"github.com/gofika/polyctl/internal/inventory"
	"github.com/gofika/polyctl/internal/platform"
)

// The lookups of the <domain|arn> of the certificate commands.

// completeCert completes the <domain|arn> of a certificate command with the
// main names of the certificates of the inventory.
func completeCert(rt *app.Runtime) app.CompletionFunc {
	return app.CompleteNames(rt, platform.AWS, platform.ResCertificate, func(ctx context.Context, r inventory.Resource) bool {
		return keepAccount(ctx, rt, r.Profile, rowAccount(r))
	})
}

// pickCertARN asks for a certificate of the inventory, of region when it is
// not "" and of keyTypes when there are some, and returns its ARN. Those in
// use are offered as well, marked so: the mark is as old as the inventory.
func pickCertARN(ctx context.Context, rt *app.Runtime, region string, keyTypes []string) (string, error) {
	return rt.PickResource(ctx, app.ResourcePick{Platform: platform.AWS, Kind: platform.ResCertificate,
		Title: "Certificate", Arg: "<domain|arn>", What: "ACM certificate",
		Filter: func(r inventory.Resource) bool {
			var c acmCertificate
			return r.Decode(&c) == nil && c.ARN != "" && (region == "" || c.Region == region) &&
				(len(keyTypes) == 0 || slices.Contains(keyTypes, normalizeKeyAlgorithm(c.KeyAlgorithm))) && keepAccount(ctx, rt, r.Profile, rowAccount(r))
		},
		Label: func(r inventory.Resource) string {
			var c acmCertificate
			_ = r.Decode(&c)
			return certOptionLabel(c.certificate(), rowAt(ctx, rt, r.Profile, rowAccount(r), c.Region).String())
		},
		Value: func(r inventory.Resource) string { return r.ID }})
}

// certARNArg parses the ARN given as <domain|arn>; region is --region.
func certARNArg(ref, region string) (acmARN, error) {
	a, ok := parseACMARN(ref)
	if !ok {
		return acmARN{}, app.UsageErrf("%q is not an ACM certificate ARN (arn:aws:acm:<region>:<account-id>:certificate/<id>)", ref)
	}
	if region != "" && region != a.Region {
		return acmARN{}, app.UsageErrf("--region %s differs from the region of %s (%s)", region, ref, a.Region)
	}
	return a, nil
}

// readCert reads a certificate live in an account of a profile and stores
// it; one that is gone leaves the inventory.
func readCert(ctx context.Context, rt *app.Runtime, profile, account, region, arn string) (*platform.Certificate, error) {
	c, err := openAccount(ctx, rt, profile, account)
	if err != nil {
		return nil, err
	}
	found, err := c.DescribeCertificate(ctx, region, arn)
	if err != nil {
		if errors.Is(err, platform.ErrNotFound) {
			dropCert(ctx, rt, profile, arn)
		}
		return nil, err
	}
	storeCert(ctx, rt, profile, *found)
	return found, nil
}

// readCertARN reads the certificate of an ARN live, through the profile of
// its account.
func readCertARN(ctx context.Context, rt *app.Runtime, ref string, a acmARN) (string, *platform.Certificate, error) {
	profile, err := acmProfileForAccount(ctx, rt, a.Account)
	if err != nil {
		return "", nil, err
	}
	found, err := readCert(ctx, rt, profile, a.Account, a.Region, ref)
	return profile, found, err
}

// certQuery narrows the lookup of the certificates of a domain.
type certQuery struct {
	// region is --region: that region of every account is asked live. "":
	// the inventory says where the certificates are.
	region string
	// keyTypes are those of --key-type, parsed. Without them the defaults of each
	// profile count, or every key type with anyKey.
	keyTypes []string
	anyKey   bool
	// sync brings the inventory up to date first, for a caller that must
	// not miss a certificate. An account that cannot be asked is a warning.
	sync bool
}

func (q certQuery) keyTypesOf(rt *app.Runtime, profile string) ([]string, error) {
	// The defaults are read first: a config.yaml that does not parse is
	// an error whatever the flags say.
	settings, err := acmDefaults(rt, profile)
	if err != nil {
		return nil, err
	}
	switch {
	case len(q.keyTypes) > 0:
		return q.keyTypes, nil
	case q.anyKey:
		return acmSyncKeyTypes, nil
	}
	return settings.keyTypes, nil
}

// findCerts returns the certificates whose main name is domain or its
// wildcard, in the accounts of the call; none is ErrNotFound.
func findCerts(ctx context.Context, rt *app.Runtime, domain string, q certQuery) ([]certHit, error) {
	logins, err := awsAccounts(rt)
	if err != nil {
		return nil, err
	}
	// The key types of each login, from its own defaults unless
	// --key-type names them.
	kts := map[string][]string{}
	for _, a := range logins {
		if kts[a.Profile], err = q.keyTypesOf(rt, a.Profile); err != nil {
			return nil, err
		}
	}
	var hits []certHit
	if q.region == "" {
		if q.sync {
			for _, a := range logins {
				if err := syncCerts(ctx, rt, a); err != nil {
					rt.Infof("warning: sync %s: %v (its certificates of %s may not all be known)", a.Label(), err, domain)
				}
			}
		}
		hits, err = certInventoryHits(ctx, rt, logins, "the certificate of "+domain, func(profile string, c acmCertificate) bool {
			return certMatchesDomain(c.certificate(), domain) && slices.Contains(kts[profile], normalizeKeyAlgorithm(c.KeyAlgorithm))
		})
	} else {
		hits, err = certsInRegion(ctx, rt, logins, domain, q.region, kts)
	}
	if err != nil {
		return nil, err
	}
	if len(hits) == 0 {
		keys := "other key types need --key-type"
		if q.anyKey {
			keys = "one with an ML-DSA key needs its ARN, or --region with --key-type"
		}
		return nil, fmt.Errorf("%w: no certificate of domain %s in the selected AWS accounts (ACM certificates belong to one region: check --region; %s)", platform.ErrNotFound, domain, keys)
	}
	return hits, nil
}

// certsInRegion asks region of every account of the logins for the
// certificates of domain. An account that cannot be asked is an error when
// no other holds one: it may hold it.
func certsInRegion(ctx context.Context, rt *app.Runtime, logins []config.AccountRef, domain, region string, kts map[string][]string) ([]certHit, error) {
	if rt.Flags.Offline {
		return nil, app.ErrOffline
	}
	var hits []certHit
	var failure error
	for _, login := range logins {
		scopes, err := scopesOf(ctx, rt, []config.AccountRef{login})
		if err != nil {
			return nil, err
		}
		for _, sc := range scopes {
			certs, err := []platform.Certificate(nil), sc.err
			if err == nil {
				certs, err = sc.c.ListCertificates(ctx, platform.CertificateFilter{Region: region, KeyTypes: kts[login.Profile]})
			}
			if err != nil {
				if len(logins) == 1 && len(scopes) == 1 {
					return nil, err
				}
				rt.Infof("warning: looking up the certificate of %s in %s: %v", domain, sc, err)
				if failure == nil {
					failure = fmt.Errorf("%s: %w", sc, err)
				}
				continue
			}
			for _, cert := range certs {
				storeCert(ctx, rt, login.Profile, cert)
				if certMatchesDomain(cert, domain) {
					hits = append(hits, certHit{profile: login.Profile, account: sc.account, cert: cert})
				}
			}
		}
	}
	if len(hits) == 0 && failure != nil {
		return nil, platform.Unanswered(fmt.Errorf("cannot tell where the certificate of %s is: %w", domain, failure))
	}
	return hits, nil
}

// syncCerts syncs the certificates of a login.
func syncCerts(ctx context.Context, rt *app.Runtime, a config.AccountRef) error {
	reps, err := rt.SyncAccount(ctx, a, []platform.ResourceType{platform.ResCertificate})
	if err != nil {
		return err
	}
	for _, r := range reps {
		if r.Err != nil {
			return r.Err
		}
	}
	return nil
}
