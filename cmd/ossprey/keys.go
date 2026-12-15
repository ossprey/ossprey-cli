package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"github.com/ossprey/ossprey-cli/internal/apitext"
	"github.com/ossprey/ossprey-cli/internal/auth"
	"github.com/ossprey/ossprey-cli/internal/client"
)

// newKeysCmd implements `ossprey keys list|revoke`: managing your own API keys
// without the dashboard, which a Scan only member cannot open. It uses the
// same bearer-token endpoints `ossprey init` creates keys on.
func newKeysCmd() *cobra.Command {
	var apiURL string
	cmd := &cobra.Command{
		Use:   "keys",
		Short: "List and revoke your Ossprey API keys",
		Long: `List and revoke the API keys you created, for example with ` + "`ossprey init`" + `.

These commands use your ` + "`ossprey login`" + ` session: an API key cannot manage
API keys. To replace a key, create a new one with ` + "`ossprey init --no-scan`" + `,
check the new key works wherever the old one was used, then revoke the old one.`,
	}
	cmd.PersistentFlags().StringVar(&apiURL, "url", envOr("OSSPREY_API_URL", defaultAPIURL), "Ossprey API URL (or OSSPREY_API_URL env var)")
	cmd.AddCommand(newKeysListCmd(&apiURL), newKeysRevokeCmd(&apiURL))
	return cmd
}

func newKeysListCmd(apiURL *string) *cobra.Command {
	return &cobra.Command{
		Use:   "list",
		Short: "List your API keys (their values are never shown again)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			c, err := keysClient(cmd.Context(), *apiURL)
			if err != nil {
				return err
			}
			keys, err := c.ListAPIKeys(cmd.Context())
			if err != nil {
				return err
			}
			out := cmd.OutOrStdout()
			if len(keys) == 0 {
				fmt.Fprintln(out, "You have no API keys. Create one with `ossprey init --no-scan`.")
				return nil
			}
			printKeys(out, keys, time.Now())
			fmt.Fprintln(cmd.ErrOrStderr(), "\nRevoke a key with `ossprey keys revoke <id or name>`.")
			return nil
		},
	}
}

func newKeysRevokeCmd(apiURL *string) *cobra.Command {
	return &cobra.Command{
		Use:   "revoke <id or name>",
		Short: "Revoke one of your API keys by id or name (see `ossprey keys list`)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ref := args[0]
			c, err := keysClient(cmd.Context(), *apiURL)
			if err != nil {
				return err
			}
			id, err := resolveKey(cmd.Context(), c, ref)
			if err != nil {
				return err
			}
			if err := c.DeleteAPIKey(cmd.Context(), id); err != nil {
				var apiErr *client.APIError
				if errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusNotFound {
					return fmt.Errorf("no API key %q of yours to revoke (it may already be revoked); `ossprey keys list` shows your keys", apitext.OneLine(ref))
				}
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "Revoked API key %s. Anything still using it is refused from its next request.\n", apitext.OneLine(ref))
			return nil
		},
	}
}

// resolveKey turns what the user typed into a key id: one of their keys with
// that id, else their one live key with that name. Anything else that is shaped
// like an id goes to the service as one, which answers for keys it does not list
// here (an admin revoking a teammate's key).
func resolveKey(ctx context.Context, c *client.Client, ref string) (string, error) {
	keys, err := c.ListAPIKeys(ctx)
	if err != nil {
		return "", err
	}
	var named []client.APIKey
	for _, k := range keys {
		if k.ID == ref {
			return k.ID, nil
		}
		if k.Name == ref && keyStatus(k, time.Now()) != "inactive" {
			named = append(named, k)
		}
	}
	switch {
	case len(named) == 1:
		return named[0].ID, nil
	case len(named) > 1:
		return "", fmt.Errorf("more than one of your keys is called %q; revoke it by id (`ossprey keys list` shows them)", apitext.OneLine(ref))
	case client.ValidKeyID(ref):
		return ref, nil
	}
	return "", fmt.Errorf("no API key %q of yours to revoke; `ossprey keys list` shows your keys", apitext.OneLine(ref))
}

// keysClient builds a bearer client from the stored login, refreshing it when
// it has expired.
func keysClient(ctx context.Context, apiURL string) (*client.Client, error) {
	token, err := auth.AccessToken(ctx, nil)
	if errors.Is(err, auth.ErrNotLoggedIn) {
		return nil, errors.New("not logged in: run `ossprey login` first (API keys are managed with your login, not with a key)")
	}
	if err != nil {
		return nil, fmt.Errorf("stored login: %w; run `ossprey login` to sign in again", err)
	}
	return client.NewBearer(apiURL, token)
}

// printKeys writes the keys as a table. Every field came over the wire, so
// each is made safe to print.
func printKeys(out io.Writer, keys []client.APIKey, now time.Time) {
	tw := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "ID\tNAME\tCREATED\tEXPIRES\tLAST USED\tSTATUS")
	for _, k := range keys {
		lastUsed := "never"
		switch {
		case k.LastUsedUnknown:
			lastUsed = "unknown"
		case k.LastUsed != "":
			lastUsed = day(k.LastUsed)
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n",
			apitext.OneLine(k.ID), apitext.OneLine(k.Name), day(k.Created), day(k.Expiry), lastUsed, keyStatus(k, now))
	}
	tw.Flush()
}

// keyStatus says whether a key still works: inactive (revoked or disabled),
// expired, active, or unknown when the service's answer does not say.
func keyStatus(k client.APIKey, now time.Time) string {
	if k.Active != nil && !*k.Active {
		return "inactive"
	}
	t, err := time.Parse(time.RFC3339, k.Expiry)
	switch {
	case err == nil && !t.After(now):
		return "expired"
	case err != nil || k.Active == nil:
		// Never claim a key works when the service did not say so.
		return "unknown"
	}
	return "active"
}

// day shortens a timestamp to its date, or shows it as sent when it is not
// RFC 3339.
func day(ts string) string {
	if ts == "" {
		return "-"
	}
	if t, err := time.Parse(time.RFC3339, ts); err == nil {
		return t.UTC().Format("2006-01-02")
	}
	return apitext.OneLine(ts)
}
