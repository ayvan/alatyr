package dns

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"net/netip"
	"strings"

	"golang.org/x/net/dns/dnsmessage"
)

// LookupIPv4 resolves a host the same way as a relay user asking the gateway.
func (s *Server) LookupIPv4(ctx context.Context, host string) ([]netip.Addr, error) {
	return lookupIPv4(host, func(q []byte) ([]byte, error) { return s.Handle(ctx, q), nil })
}

// LookupIPv4 sends a real A query to the specified DNS server.
func (e NetExchanger) LookupIPv4(ctx context.Context, server netip.AddrPort, host string) ([]netip.Addr, error) {
	return lookupIPv4(host, func(q []byte) ([]byte, error) { return e.Exchange(ctx, server, q) })
}

func lookupIPv4(host string, exchange func([]byte) ([]byte, error)) ([]netip.Addr, error) {
	name, err := dnsmessage.NewName(dotted(host))
	if err != nil {
		return nil, err
	}
	question := dnsmessage.Question{Name: name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}
	query := dnsmessage.Message{
		Header:    dnsmessage.Header{ID: uint16(rand.Uint32()), RecursionDesired: true},
		Questions: []dnsmessage.Question{question},
	}
	raw, err := query.Pack()
	if err != nil {
		return nil, err
	}
	raw, err = exchange(raw)
	if err != nil {
		return nil, err
	}
	var answer dnsmessage.Message
	if err := answer.Unpack(raw); err != nil || !answer.Response || answer.ID != query.ID {
		return nil, errors.New("некорректный ответ DNS")
	}
	if len(answer.Questions) != 1 || answer.Questions[0].Type != question.Type || answer.Questions[0].Class != question.Class ||
		!strings.EqualFold(answer.Questions[0].Name.String(), name.String()) {
		return nil, errors.New("ответ DNS не соответствует запросу")
	}
	if answer.RCode != dnsmessage.RCodeSuccess {
		return nil, fmt.Errorf("DNS: %s", answer.RCode)
	}
	var ips []netip.Addr
	for _, rr := range answer.Answers {
		if a, ok := rr.Body.(*dnsmessage.AResource); ok && rr.Header.Class == dnsmessage.ClassINET {
			ips = append(ips, netip.AddrFrom4(a.A))
		}
	}
	if len(ips) == 0 {
		return nil, errors.New("в ответе DNS нет IPv4-адресов")
	}
	return ips, nil
}
