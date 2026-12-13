// Hiddify WireGuard noise options. They used to live in hiddify's wireguard-go
// fork; sing-box 1.14 uses SagerNet's wireguard-go, so the option types stay
// here to keep configs that carry "noise" parsing. //H
package option

import (
	"crypto/rand"
	"encoding/json"
	"fmt"
	"math/big"
	"strconv"
	"strings"
)

type WireGuardNoiseOptions struct {
	FakePacket WireGuardFakePacketOptions `json:"fake_packet"`
}

type WireGuardFakePacketOptions struct {
	Enabled  bool                `json:"enabled,omitempty"`
	Count    WireGuardNoiseRange `json:"count,omitempty"`
	Size     WireGuardNoiseRange `json:"size,omitempty"`
	Delay    WireGuardNoiseRange `json:"delay,omitempty"`
	Mode     string              `json:"mode,omitempty"`
	Header   []byte              `json:"header,omitempty"`
	NoModify bool                `json:"no_modify,omitempty"`
}

type WireGuardNoiseRange struct {
	From int32 `json:"from"`
	To   int32 `json:"to"`
}

func (c *WireGuardNoiseRange) Build() *WireGuardNoiseRange {
	return (*WireGuardNoiseRange)(c)
}

func (c *WireGuardNoiseRange) MarshalJSON() ([]byte, error) {
	if c.From == 0 && c.To == 0 {
		return json.Marshal("")
	}
	return json.Marshal(fmt.Sprintf("%d-%d", c.From, c.To))
}

func (c *WireGuardNoiseRange) UnmarshalJSON(content []byte) error {
	var rangeValue struct {
		From int32 `json:"from"`
		To   int32 `json:"to"`
	}
	var stringValue string

	if err := json.Unmarshal(content, &stringValue); err == nil {
		if stringValue == "" {
			rangeValue.From, rangeValue.To = 0, 0
		} else {
			parts := strings.Split(stringValue, "-")
			if len(parts) != 2 {
				from, err := strconv.ParseInt(parts[0], 10, 32)
				if err != nil {
					return err
				}
				rangeValue.From, rangeValue.To = int32(from), int32(from)
			} else {
				from, err := strconv.ParseInt(parts[0], 10, 32)
				if err != nil {
					return err
				}
				to, err := strconv.ParseInt(parts[1], 10, 32)
				if err != nil {
					return err
				}
				rangeValue.From, rangeValue.To = int32(from), int32(to)
			}
		}
	} else {
		var intValue int
		if err := json.Unmarshal(content, &intValue); err == nil {
			rangeValue.From, rangeValue.To = int32(intValue), int32(intValue)
		} else if err := json.Unmarshal(content, &rangeValue); err != nil {
			return err
		}

	}
	if rangeValue.From > rangeValue.To {
		return fmt.Errorf("invalid range")
	}
	*c = WireGuardNoiseRange{rangeValue.From, rangeValue.To}
	return nil
}
func (c WireGuardNoiseRange) Rand() int {
	return int(wireGuardNoiseRandBetween(int64(c.From), int64(c.To)))
}

func wireGuardNoiseRandBetween(from int64, to int64) int64 {
	if from == to {
		return from
	}
	if from > to {
		from, to = to, from
	}
	bigInt, _ := rand.Int(rand.Reader, big.NewInt(to-from))
	return from + bigInt.Int64()
}
