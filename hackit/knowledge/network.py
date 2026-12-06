"""Traffic analysis and basic network utilities."""
from hackit.knowledge import RiskLevel, ToolInfo

TOOLS: list[ToolInfo] = [
    ToolInfo(
        name="tcpdump",
        category="network",
        package="tcpdump",
        summary="Command-line packet capture.",
        description=(
            "tcpdump records the network packets that pass through a network interface, either printing a "
            "summary of each or saving them to a .pcap file that can be analyzed later with Wireshark or tshark."
        ),
        when_to_use="Use it to see what traffic your machine sends and receives, or to capture a lab exercise. Only capture on networks you own or are authorized to monitor.",
        risk=RiskLevel.PASSIVE,
        requires_target_auth=False,
        command_template="sudo tcpdump -i <interface> -nn -w <capture_file>",
        args_explained={
            "-i": "Network interface to listen on (see names with: ip a)",
            "-nn": "Don't resolve hostnames or port names; faster and clearer",
            "-w": "Write raw packets to a file",
            "-r": "Read packets back from a saved file",
            "-c": "Stop after this many packets",
            "port 80": "A capture filter: only packets involving port 80",
        },
        example="sudo tcpdump -i eth0 -nn -c 100 port 80",
        expected_output="One line per packet: timestamp, source, destination, protocol and flags.",
        common_errors=[
            "'Permission denied': capturing needs root, so use sudo",
            "'No such device': check the interface name with ip a",
        ],
        next_steps=["Open the capture in Wireshark", "Filter it with tshark -r <capture_file> -Y <filter>"],
        tags=["packet capture", "sniff", "pcap", "traffic", "network"],
        alternatives=["tshark"],
    ),
    ToolInfo(
        name="tshark",
        category="network",
        package="tshark",
        summary="Command-line version of Wireshark for reading and filtering captures.",
        description="tshark can capture live traffic or read a saved capture, decode hundreds of protocols, and filter or extract specific fields with Wireshark's display-filter language.",
        when_to_use="Use it to analyze a .pcap file from the terminal, or to pull specific fields (hosts, URLs, credentials in cleartext protocols from your own lab) out of a capture.",
        risk=RiskLevel.PASSIVE,
        requires_target_auth=False,
        command_template="tshark -r <capture_file>",
        args_explained={
            "-r": "Read packets from a saved capture file",
            "-i": "Capture live from an interface instead",
            "-Y": "Display filter, e.g. -Y http.request",
            "-T fields -e <field>": "Print only chosen fields, e.g. -T fields -e ip.src",
            "-c": "Stop after this many packets",
        },
        example="tshark -r capture.pcap -Y http.request -T fields -e ip.src -e http.host",
        expected_output="A decoded list of packets, or only the fields you selected.",
        common_errors=["'Couldn't run dumpcap': capturing live may need sudo or membership in the wireshark group"],
        next_steps=["Follow a conversation in Wireshark's GUI", "Export interesting objects for closer study"],
        tags=["packet analysis", "pcap", "wireshark", "protocol", "network"],
        alternatives=["tcpdump"],
    ),
    ToolInfo(
        name="netcat",
        category="network",
        package="netcat-traditional",
        summary="The 'Swiss army knife' for reading and writing data over network connections.",
        description=(
            "netcat (the nc command) opens TCP or UDP connections or listens for them. It is used to check "
            "whether a port is reachable, to talk to a service by hand, to move files in a lab, and to receive "
            "connections in exercises."
        ),
        when_to_use="Use it to test whether a port is open or to talk to a service manually while learning how a protocol works.",
        risk=RiskLevel.LOW,
        requires_target_auth=True,
        command_template="nc -zv <target> <port>",
        args_explained={
            "-z": "Scan only: check if the port is open without sending data",
            "-v": "Verbose output",
            "-n": "Don't do DNS lookups",
            "-l": "Listen for an incoming connection instead of connecting out",
            "-p": "Port to listen on (with -l)",
            "-u": "Use UDP instead of TCP",
            "-w": "Timeout in seconds",
        },
        example="nc -zv 10.10.10.5 22",
        expected_output="A message saying whether the connection to that port succeeded.",
        common_errors=["'Connection refused': nothing is listening on that port, or a firewall rejected it"],
        next_steps=["Run nmap -sV against the open port to identify the service"],
        tags=["port check", "connect", "listener", "tcp", "udp", "nc"],
        alternatives=["nmap"],
    ),
]
