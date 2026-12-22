import subprocess, sys

def resolve(domain, record_type):
    try:
        result = subprocess.run(["dig", domain, record_type], capture_output=True, text=True, check=True)
        output = result.stdout

        # Check the status
        for line in output.split('\n'):
            if "status:" in line:
                status_line = line
                break

        if status_line.__contains__("NOERROR"):
            ips = (output.split("ANSWER SECTION:")[1]).split(";; Query time:")[0]

            data = ips.split("\n")
            records = []
            if record_type != "TXT":
                for record in data:
                    if record != '':
                        info = record.split()
                        if record_type in ['A', "AAAA", "NS"]:
                            records.append({"domain": info[0], "ttl": info[1], "class": info[2], "type": info[3], "value": info[4]})
                        elif record_type == "MX":
                            records.append({"domain": info[0], "ttl": info[1], "class": info[2], "type": info[3], "priority": info[4], "value": info[5]})
                        elif record_type == "CNAME":
                            records.append({"alias": info[0], "ttl": info[1], "class": info[2], "type": info[3], "value": info[4]})
                        elif record_type == "SOA":
                            records.append({"domain": info[0], "ttl": info[1], "class": info[2], "type": info[3], "value": {"primary_name_server": info[4], "administrator_contact": info[5], "serial_number": info[6], "refresh_interval": info[7], "retry_interval": info[8], "expire_interval": info[9], "negative_caching_ttl": info[10]}})

            else:
                    
                for record in data:
                    if record != '':
                        before_values = (record.split('"')[0]).split()
                        after_values = (record.split('"')[1:])
                        info = []
                        info_dict = {}
                        for value in before_values:
                            if value != '':
                                info.append(value.strip())
                        info_dict["domain"] = info[0]
                        info_dict["ttl"] = info[1]
                        info_dict["class"] = info[2]
                        info_dict["type"] = info[3]
                        parts = [p.strip() for p in after_values if p.strip() != '']
                        info_dict["value"] = parts
                        records.append(info_dict)

            print(records)

        elif status_line.__contains__("NXDOMAIN"):
            print("Domain name does not exist.")

        elif status_line.__contains__("SERVFAIL"):
            print("DNS server failed to process the query.")

        elif status_line.__contains__("REFUSED"):
            print("DNS server refused the query.")

        elif status_line.__contains__("FORMERR"):
            print("DNS server detected a malformed query.")

        elif status_line.__contains__("NOTIMP"):
            print("DNS server doesn't support the requested operation.")

        else:
            print("Unknown error.")
    except Exception as e:
        print("Error : ", e)

if __name__ == "__main__":
    if len(sys.argv) == 3:
        record_type = sys.argv[2].upper()
        supported_record_types = {'A', "AAAA", "MX", "NS", "TXT", "SOA", "CNAME"}
        if record_type in supported_record_types:
            resolve(sys.argv[1], record_type)
        else:
            print("""
Wrong record type. Record types are :
- A
- AAAA
- MX
- NS
- TXT
- SOA
- CNAME
""")
    elif len(sys.argv) == 2:
        resolve(sys.argv[1], 'A')
    else:
        print("Please write the domain and record type (optional, A by default). eg. python script_trace_net.py google.com AAAA")
