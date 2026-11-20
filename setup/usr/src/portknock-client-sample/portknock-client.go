package main

import (
  "bytes"
	"crypto/aes"
	"crypto/sha256"
	"crypto/cipher"
	"crypto/md5"
	"encoding/base64"
  "encoding/hex"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"regexp"
	"strconv"
	"time"
)

func main() {
	var serverIP string
	var serverPort int
	var user string
	var password string
	var servicios string

	// Analiza los argumentos de la línea de comandos
	flag.StringVar(&serverIP, "serverIP", "servidor.issabel", "Server IP address")
	flag.IntVar(&serverPort, "serverPort", 12343, "Server port")
	flag.StringVar(&user, "user", "admin", "User")
	flag.StringVar(&password, "password", "password", "Password")
	flag.StringVar(&servicios, "servicios", "HTTPS,SSH", "Services")

	flag.Parse()

	tstamp := time.Now().Unix()
	externalContent, err := http.Get("http://checkip.dyndns.com/")
	if err != nil {
		fmt.Println("Unable to find the external IP address:", err)
		return
	}
	defer externalContent.Body.Close()
	body, err := io.ReadAll(io.LimitReader(externalContent.Body, 4096))
	if err != nil {
		fmt.Println("Unable to find the external IP address:", err)
		return
	}
	re := regexp.MustCompile(`Current IP Address: \[?([:.0-9a-fA-F]+)\]?`)
	matches := re.FindStringSubmatch(string(body))
	if matches == nil {
		fmt.Println("Unable to find the external IP address in the checkip answer")
		return
	}
	externalIP := matches[1]

	data := fmt.Sprintf("%d:%s:%s", tstamp, externalIP, servicios)
	md5Password := GetMD5Hash(password)
	payload,err := GetAESEncrypted(data, md5Password)
  	if err != nil {
		fmt.Println("Encryption error:", err)
		return
	}

	fmt.Printf("Sending knock to IP %s, port %d for user %s, data %s, payload %s\n\n", serverIP, serverPort, user, data, payload)

	message := fmt.Sprintf("%s:%s", user, payload)

	conn, err := net.Dial("udp", net.JoinHostPort(serverIP, strconv.Itoa(serverPort)))
	if err != nil {
		fmt.Println("Error:", err)
		return
	}
	defer conn.Close()

	conn.Write([]byte(message))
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
    iv := hashed[aes.BlockSize:aes.BlockSize+8]

    return key, iv, nil
}
