package wireguard_test

import (
	"context"
	"strings"
	"testing"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json"

	"github.com/stretchr/testify/require"
)

// A key that is cut short in a copied profile is still good Base64. It was only
// noticed by the device, when the core started, and then no node could be used.
func TestAKeyOfTheWrongLengthIsRefusedBeforeTheStart(t *testing.T) {
	t.Parallel()
	const (
		private = "cPXCrPOdoZiZqXZ/3pSCBQ7pHHk7tEEKQPSMbdcEMHs="
		public  = "kRSbVNEBTmyQnDuFKsGWh1LBIJBoOmMmiaGDSbeJvBw="
		shared  = "31aIhAPwktDGpH4JDhA8GNvjFXEf/a6+UaQRyOAiyfM="
		profile = `{"log":{"disabled":true},"endpoints":[{"type":"wireguard","tag":"wg","address":["10.0.0.2/32"],"private_key":"` + private + `",
			"peers":[{"address":"wg.example.invalid","port":1,"public_key":"` + public + `","pre_shared_key":"` + shared + `","allowed_ips":["0.0.0.0/0"]}]}]}`
	)
	create := func(profile string) (*box.Box, error) {
		ctx := include.Context(context.Background())
		options, err := json.UnmarshalExtendedContext[option.Options](ctx, []byte(profile))
		require.NoError(t, err)
		return box.New(box.Options{Context: ctx, Options: options})
	}
	for name, key := range map[string]string{"private": private, "public": public, "pre shared": shared} {
		_, err := create(strings.Replace(profile, key, key[:40], 1))
		require.ErrorContains(t, err, name+" key")
		require.ErrorContains(t, err, "32 bytes, not 30")
	}

	instance, err := create(profile)
	require.NoError(t, err)
	defer instance.Close()
	require.NoError(t, instance.Start(), "nor does a server without an address keep the core from starting")
}
