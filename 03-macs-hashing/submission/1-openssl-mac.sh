#!/bin/bash

KEY=$(cat key.hex)
IV=$(cat iv.hex)
Message=&(cat message.txt)


MAC1=$(openssl mac -digest SHA256 -macopt hexkey:$KEY -in message.txt HMAC)
echo "MAC1 (HMAC-SHA256): $MAC1"
echo

MAC2=$(openssl mac -cipher AES-128-CBC -macopt hexkey:$KEY -in message.txt CMAC)
echo "MAC2 (CMAC-AES128-CBC): $MAC2"
echo


MAC3=$(openssl mac -cipher AES-128-GCM -macopt hexiv:$IV -macopt hexkey:$KEY -in message.txt GMAC)
echo "MAC3 (GMAC-AES128-GCM): $MAC3"
echo

FLAG="cs409{${MAC1}_${MAC2}_${MAC3}}"
echo "$FLAG"