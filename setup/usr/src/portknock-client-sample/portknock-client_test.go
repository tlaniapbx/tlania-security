// Tlania PBX
// Open Source IP Telephony and Unified Communications
// https://github.com/tlaniapbx
// Based on Issabel 5
//
// Copyright (C) 2026 Evert Daniel Romero Garrido <tlaniapbx@gmail.com>
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation; either version 2 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU General Public License for more details.
//
// SPDX-FileCopyrightText: 2026 Evert Daniel Romero Garrido <tlaniapbx@gmail.com>
// SPDX-License-Identifier: GPL-2.0-or-later

// Pruebas del cliente de ejemplo: el paquete lleva por omisión la dirección local del socket
// hacia el servidor (la que el validador compara con el origen en la red local), -ip la
// sustituye, y el formato "usuario:base64(AES-CBC("timestamp:ip:servicios"))" no cambia.
// Ejecutar: go test portknock-client.go portknock-client_test.go

package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"encoding/base64"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"
)

// listen abre un servidor UDP en 127.0.0.1 con puerto libre.
func listen(t *testing.T) *net.UDPConn {
	t.Helper()
	l, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { l.Close() })
	return l
}

// receive lee un paquete y lo descifra como lo hace tlania-portknock-validate.
func receive(t *testing.T, l *net.UDPConn, password string) (user, plaintext, source string) {
	t.Helper()
	buf := make([]byte, 2048)
	l.SetReadDeadline(time.Now().Add(5 * time.Second))
	n, from, err := l.ReadFromUDP(buf)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	parts := strings.SplitN(string(buf[:n]), ":", 2)
	if len(parts) != 2 {
		t.Fatalf("packet is not user:payload: %q", buf[:n])
	}
	raw, err := base64.StdEncoding.DecodeString(parts[1])
	if err != nil || len(raw) == 0 || len(raw)%aes.BlockSize != 0 {
		t.Fatalf("payload is not base64 AES blocks: %q (%v)", parts[1], err)
	}
	k, iv, _ := generateKeyAndIV(GetMD5Hash(password))
	block, err := aes.NewCipher([]byte(fmt.Sprintf("%x", k)))
	if err != nil {
		t.Fatal(err)
	}
	cipher.NewCBCDecrypter(block, []byte(fmt.Sprintf("%x", iv))).CryptBlocks(raw, raw)
	pad := int(raw[len(raw)-1])
	if pad < 1 || pad > aes.BlockSize || pad > len(raw) {
		t.Fatalf("bad PKCS7 padding %d: wrong key or corrupted payload", pad)
	}
	return parts[0], string(raw[:len(raw)-pad]), from.IP.String()
}

func TestDefaultSourceIsLocalSocketAddress(t *testing.T) {
	l := listen(t)
	data, err := knock(&bytes.Buffer{}, l.LocalAddr().String(), "admin", "secreto", "HTTPS", "", 1700000000)
	if err != nil {
		t.Fatalf("knock: %v", err)
	}
	user, plain, source := receive(t, l, "secreto")
	if user != "admin" || plain != "1700000000:127.0.0.1:HTTPS" || plain != data {
		t.Fatalf("got user %q plaintext %q (returned %q), want admin and 1700000000:127.0.0.1:HTTPS", user, plain, data)
	}
	if source != "127.0.0.1" {
		t.Fatalf("packet source %q, want 127.0.0.1", source)
	}
}

func TestIPFlagOverridesSource(t *testing.T) {
	l := listen(t)
	if _, err := knock(&bytes.Buffer{}, l.LocalAddr().String(), "ana", "clave", "HTTPS,SSH", "203.0.113.7", 1700000001); err != nil {
		t.Fatalf("knock: %v", err)
	}
	user, plain, _ := receive(t, l, "clave")
	if user != "ana" || plain != "1700000001:203.0.113.7:HTTPS,SSH" {
		t.Fatalf("got user %q plaintext %q, want ana and 1700000001:203.0.113.7:HTTPS,SSH", user, plain)
	}
}

func TestInvalidOrIPv6SourceIsRejected(t *testing.T) {
	l := listen(t)
	for _, ip := range []string{"not-an-ip", "2001:db8::1"} {
		if _, err := knock(&bytes.Buffer{}, l.LocalAddr().String(), "admin", "x", "HTTPS", ip, 1); err == nil {
			t.Errorf("-ip %q: want an error (the packet only carries IPv4)", ip)
		}
	}
}

// La línea que se imprime es la misma que el cliente siempre ha impreso: antes de enviar, con la carga útil y una línea en blanco.
func TestOutputKeepsTheOriginalLine(t *testing.T) {
	l := listen(t)
	var out bytes.Buffer
	data, err := knock(&out, l.LocalAddr().String(), "admin", "secreto", "HTTPS", "", 1700000000)
	if err != nil {
		t.Fatal(err)
	}
	host, port, _ := net.SplitHostPort(l.LocalAddr().String())
	prefix := fmt.Sprintf("Sending knock to IP %s, port %s for user admin, data %s, payload ", host, port, data)
	if !strings.HasPrefix(out.String(), prefix) || !strings.HasSuffix(out.String(), "\n\n") {
		t.Fatalf("output %q, want the line %q... ending in a blank line", out.String(), prefix)
	}
	payload := strings.TrimSuffix(strings.TrimPrefix(out.String(), prefix), "\n\n")
	if _, err := base64.StdEncoding.DecodeString(payload); err != nil || payload == "" {
		t.Fatalf("payload %q is not the base64 packet", payload)
	}
}
