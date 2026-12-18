# stellantis-ssdp

Go client for the Stellantis "2.0" apps (Jeep 2.0, MyPeugeot 2.0, MyCitroen, MyOpel, MyVauxhall, MyLancia).
It logs in like the app does and reads vehicle telemetry from the SSDP gateway. Optionally it wakes the
vehicle up with a remote command, which needs the app PIN and an inWebo soft token that is activated once
with an SMS code.

Only Jeep was verified with a real account.

The protocol is based on the research in [py-stellantis-ssdp](https://github.com/hass-uconnect/py-stellantis-ssdp) (Apache-2.0).

## Usage

```go
cfg := ssdp.Config{
	Client: http.DefaultClient, // optional, e.g. a tracing client
	Store:  store,              // optional, persists the rotating tokens
}

brand, _ := ssdp.LookupBrand("jeep")

identity, err := ssdp.NewIdentity(cfg, brand, "user@example.com", "password")
client := ssdp.NewAPI(cfg, identity)

vins, err := client.Vehicles()
telemetry, err := client.Telemetry(vins[0])
energy, ok := telemetry.Electric() // traction battery: energy.Level (SoC), energy.Autonomy

// optional: wake the vehicle up for fresh telemetry
remote, err := ssdp.NewRemote(cfg, identity, client, "1234", "")
if errors.Is(err, ssdp.ErrSMSCode) {
	// an SMS was sent, call again with its code once
}
err = remote.WakeUp(vins[0])
```

`Store` keeps the tokens across restarts. The servers rotate refresh tokens and the soft token keys with every
renewal, so `Save` has to write durably before it returns. Without a store, everything lives in memory and a new
SMS code is needed after every restart.

Identities and remote clients are shared per account, so several vehicles of one account use the same tokens.

## License

Apache-2.0
