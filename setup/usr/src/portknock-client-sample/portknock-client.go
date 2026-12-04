package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/md5"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"time"
)

func main() {
	var serverIP string
	var serverPort int
	var user string
	var password string
	var servicios string
	var sourceIP string

	// Analiza los argumentos de la línea de comandos
	flag.StringVar(&serverIP, "serverIP", "servidor.tlania", "Server IP address")
	flag.IntVar(&serverPort, "serverPort", 12343, "Server port")
	flag.StringVar(&user, "user", "admin", "User")
	flag.StringVar(&password, "password", "password", "Password")
	flag.StringVar(&servicios, "servicios", "HTTPS,SSH", "Services")
	flag.StringVar(&sourceIP, "ip", "", "IPv4 address the server sees as the source of the knock\n"+
		"(default: the local address of this computer towards the server)")
	flag.Usage = func() {
		fmt.Fprintf(flag.CommandLine.Output(), "Usage: %s [options]\n\n"+
			"Sends a port knock to a Tlania server. The packet carries the address the\n"+
			"server sees as its source. By default it is the local address of this computer\n"+
			"towards the server, which is right on the local network. Behind NAT (knocking\n"+
			"from the internet) pass the public address with -ip.\n\nOptions:\n", os.Args[0])
		flag.PrintDefaults()
	}

	flag.Parse()

	if _, err := knock(os.Stdout, net.JoinHostPort(serverIP, strconv.Itoa(serverPort)), user, password, servicios, sourceIP, time.Now().Unix()); err != nil {
		fmt.Println("Error:", err)
		os.Exit(1)
	}
}

// knock envía el paquete "usuario:payload" por UDP a server (host:puerto). El payload cifra
// "timestamp:ip:servicios", donde ip es override o, si está vacío, la dirección local del
// socket hacia el servidor. Devuelve el texto plano cifrado.
func knock(out io.Writer, server, user, password, servicios, override string, tstamp int64) (string, error) {
	conn, err := net.Dial("udp", server)
	if err != nil {
		return "", err
	}
	defer conn.Close()

	ip, err := knockSourceIP(conn, override)
	if err != nil {
		return "", err
	}

	data := fmt.Sprintf("%d:%s:%s", tstamp, ip, servicios)
	payload, err := GetAESEncrypted(data, GetMD5Hash(password))
	if err != nil {
		return "", fmt.Errorf("encryption error: %v", err)
	}
	host, port, _ := net.SplitHostPort(server)
	fmt.Fprintf(out, "Sending knock to IP %s, port %s for user %s, data %s, payload %s\n\n", host, port, user, data, payload)
	if _, err := conn.Write([]byte(fmt.Sprintf("%s:%s", user, payload))); err != nil {
		return "", err
	}
	return data, nil
}

// knockSourceIP devuelve la dirección que viaja en el paquete: override si se indicó, si no
// la dirección local de conn (la que el servidor ve como origen cuando no hay NAT). El
// validador del servidor separa los campos con ':', así que solo admite IPv4.
func knockSourceIP(conn net.Conn, override string) (string, error) {
	var ip net.IP
	if override != "" {
		ip = net.ParseIP(override)
		if ip == nil {
			return "", fmt.Errorf("invalid -ip address: %q", override)
		}
	} else if addr, ok := conn.LocalAddr().(*net.UDPAddr); ok {
		ip = addr.IP
	}
	if ip == nil || ip.To4() == nil {
		return "", errors.New("the knock carries an IPv4 address: connect to the server over IPv4 or pass -ip")
	}
	return ip.To4().String(), nil
}

func GetAESEncrypted(plaintext string, mkey string) (string, error) {
	key1, iv1, err := generateKeyAndIV(mkey)
	if err != nil {
		return "", err
	}
	key := fmt.Sprintf("%x", key1)
	iv := fmt.Sprintf("%x", iv1)

	// PKCS7 siempre agrega relleno (un bloque completo cuando la longitud es múltiplo
	// de 16), como espera openssl_decrypt en el servidor
	plainTextBlock := padPKCS7([]byte(plaintext), aes.BlockSize)
	block, err := aes.NewCipher([]byte(key))

	if err != nil {
		return "", err
	}

	ciphertext := make([]byte, len(plainTextBlock))
	mode := cipher.NewCBCEncrypter(block, []byte(iv))
	mode.CryptBlocks(ciphertext, plainTextBlock)

	str := base64.StdEncoding.EncodeToString(ciphertext)

	return str, nil
}

// PKCS7 padding
func padPKCS7(data []byte, blockSize int) []byte {
	padding := blockSize - len(data)%blockSize
	padText := bytes.Repeat([]byte{byte(padding)}, padding)
	return append(data, padText...)
}

func GetMD5Hash(text string) string {
	hash := md5.Sum([]byte(text))
	return hex.EncodeToString(hash[:])
}

func generateKeyAndIV(text string) ([]byte, []byte, error) {

	// Aplica un hash al texto para generar bytes pseudoaleatorios
	hashed := sha256.Sum256([]byte(text))

	// Toma los primeros 32 bytes para la clave
	key := hashed[:aes.BlockSize]

	// Toma 16 bytes para el IV
	iv := hashed[aes.BlockSize : aes.BlockSize+8]

	return key, iv, nil
}
