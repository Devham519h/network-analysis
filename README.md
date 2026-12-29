# Network Analysis

A packet sniffer and port scan detector in Python, built with Scapy and run in Docker. I built it in stages, from printing packet summaries to detecting a scan, and checked the captured data in Wireshark.

Network captures should only be done in a controlled environment, like a Docker container, or on networks where you are permitted to do so.

## Usage

Build the image and start the detector:

    docker build -t pcapture .
    docker run --rm -it --name cap pcapture

In a second terminal, find the detector's IP address, then scan it from another container:

    docker exec cap ip -4 addr show eth0
    docker run --rm pcapture python -c "import socket; [socket.socket().connect_ex(('172.17.0.2', p)) for p in range(1, 101)]"

Replace `172.17.0.2` if your address is different. Press `Ctrl+C` to stop the detector.

Each stage has its own `sniff()` line at the bottom of `pcapture.py`. To run an earlier stage, uncomment its line and comment out the others. Stage 4 also needs a shared folder so the capture is saved outside the container:

    docker run --rm -it --name cap -v "$(pwd)/captures:/captures" pcapture

## 1. Capture packets

`sniff()` calls a function on every packet it captures. My first one printed a summary of each packet. With a limit of 5, all I caught was the container's own startup traffic: ICMPv6 multicast reports and ARP.

![Startup traffic](images/01-startup-traffic.png)

I raised the limit to 20 and requested `example.com` from a second terminal. This time the capture shows the DNS lookup, the TCP handshake (`S`, `SA`, `A`) and the web request.

![Web request](images/02-web-request.png)

## 2. Read the fields

`packet_info_fields()` checks which layers a packet has, then prints its IP addresses, its ports, and the length and checksum for UDP.

## 3. Filter the traffic

Filtering for TCP still showed IP information. That's because TCP runs on top of IP, so every TCP packet here has an IP layer too. I then used `udp port 53` to capture only DNS.

![DNS filter](images/03-dns-filter.png)

The screenshot says "UDP Header Length", but that field covers the header and the data, so I renamed it "UDP Length" in the code.

## 4. Check it in Wireshark

I saved 20 packets with `wrpcap()`, opened the file in Wireshark and compared it with my terminal output. The values matched. For example, here is the last packet in my terminal:

![Last packet in the terminal](images/04-terminal-packet.png)

Wireshark shows the same IP addresses and ports for packet 20:

![The same packet in Wireshark](images/05-wireshark.png)

The capture is in [`captures/stage4.pcap`](captures/stage4.pcap).

## 5. Detect a port scan

The detector records which ports each IP address tries and prints an alert when one goes over 10. My first version had two problems:

![Before the fix](images/06-before-fix.png)

- **It accused the wrong machine.** `172.17.0.3` was scanning `172.17.0.2`, but both were flagged. The target replies to every closed port, and those replies looked like a scan. I fixed it by counting only connection attempts (SYN packets).
- **It repeated the same alert.** I added a set of IPs that already triggered an alert, so each one is reported once.

The same scan now gives one alert, for the right machine:

![After the fix](images/07-after-fix.png)

## Known limitations

- A limit of 10 ports is a tradeoff: lower means more false positives, higher means missed scans
- Port counts never reset, so a busy but harmless machine could eventually trigger an alert
- Only detects TCP scans that use SYN packets
- Only sees traffic that reaches its own container
