import csv
import json
import re
import sys


class PIIDetector:
    def __init__(self):
        # Simple patterns to find personal information
        self.phone_pattern = re.compile(r'\b\d{10}\b')
        self.aadhar_pattern = re.compile(r'\b\d{4}\s?\d{4}\s?\d{4}\b')
        self.passport_pattern = re.compile(r'\b[A-Z]\d{7}\b')
        self.upi_pattern = re.compile(r'\b[\w.-]+@[\w.-]+\b|\b\d{10}@\w+\b')
        self.email_pattern = re.compile(r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b')
        
    def is_standalone_pii(self, key, value):
        # Check if a single field contains personal information
        if not isinstance(value, str):
            value = str(value)
            
        # Phone number check
        if key in ['phone', 'contact'] or self.phone_pattern.match(value):
            return True
            
        # Aadhar number check
        if key == 'aadhar' or self.aadhar_pattern.match(value):
            return True
            
        # Passport check
        if key == 'passport' or self.passport_pattern.match(value):
            return True
            
        # UPI ID check
        if key == 'upi_id' or (self.upi_pattern.match(value) and '@' in value):
            return True
            
        return False
    
    def is_combinatorial_pii(self, record):
        # Check if record has multiple personal information fields together
        pii_fields = []
        
        # Check for full name
        if 'name' in record and record['name']:
            name_parts = str(record['name']).split()
            if len(name_parts) >= 2:
                pii_fields.append('name')
        elif 'first_name' in record and 'last_name' in record:
            if record['first_name'] and record['last_name']:
                pii_fields.append('name')
        
        # Email address check
        if 'email' in record and record['email']:
            if self.email_pattern.match(str(record['email'])):
                pii_fields.append('email')
        
        # Physical address check
        address_components = 0
        if 'address' in record and record['address']:
            address_components += 1
        if 'city' in record and record['city']:
            address_components += 1
        if 'pin_code' in record and record['pin_code']:
            address_components += 1
        
        if address_components >= 3:
            pii_fields.append('address')
        
        # Device or IP address with other info
        if ('device_id' in record or 'ip_address' in record) and len(pii_fields) > 0:
            pii_fields.append('device')
        
        return len(pii_fields) >= 2
    
    def redact_value(self, key, value):
        # Hide personal information values
        if not isinstance(value, str):
            value = str(value)
            
        if key in ['phone', 'contact']:
            return value[:2] + 'X' * 6 + value[-2:] if len(value) == 10 else '[HIDDEN]'
        elif key == 'aadhar':
            clean_aadhar = re.sub(r'\s', '', value)
            if len(clean_aadhar) == 12:
                return clean_aadhar[:2] + 'X' * 8 + clean_aadhar[-2:]
            return '[HIDDEN]'
        elif key == 'passport':
            return value[0] + 'X' * (len(value) - 1)
        elif key == 'upi_id':
            if '@' in value:
                parts = value.split('@')
                return parts[0][:2] + 'X' * (len(parts[0]) - 2) + '@' + parts[1]
            return '[HIDDEN]'
        elif key == 'email':
            if '@' in value:
                parts = value.split('@')
                return parts[0][:2] + 'X' * (len(parts[0]) - 2) + '@' + parts[1]
            return '[HIDDEN]'
        elif key in ['name', 'first_name', 'last_name']:
            if ' ' in value:
                names = value.split()
                return ' '.join([n[0] + 'X' * (len(n) - 1) for n in names])
            return value[0] + 'X' * (len(value) - 1)
        elif key == 'address':
            return '[HIDDEN_ADDRESS]'
        elif key in ['device_id', 'ip_address']:
            return '[HIDDEN_ID]'
        else:
            return '[HIDDEN]'
    
    def process_record(self, record_data):
        # Process one record to find and hide personal information
        redacted_data = record_data.copy()
        has_pii = False
        
        # Check each field for personal information
        for key, value in record_data.items():
            if value is not None and str(value).strip():
                if self.is_standalone_pii(key, str(value)):
                    redacted_data[key] = self.redact_value(key, str(value))
                    has_pii = True
        
        # Check for multiple personal information fields together
        if self.is_combinatorial_pii(record_data):
            has_pii = True
            # Hide the personal information fields
            for key in ['name', 'first_name', 'last_name', 'email', 'address', 'device_id', 'ip_address']:
                if key in redacted_data and record_data[key] and str(record_data[key]).strip():
                    redacted_data[key] = self.redact_value(key, str(record_data[key]))
        
        return redacted_data, has_pii


def main():
    input_file = sys.argv[1]
    output_file = "redacted_output.csv"
    
    detector = PIIDetector()
    
    with open(input_file, 'r', encoding='utf-8') as infile:
        reader = csv.DictReader(infile)
        
        json_column = 'data_json'
        
        with open(output_file, 'w', encoding='utf-8', newline='') as outfile:
            fieldnames = ['record_id', 'redacted_data_json', 'is_pii']
            writer = csv.DictWriter(outfile, fieldnames=fieldnames)
            writer.writeheader()
            
            for row in reader:
                record_id = row['record_id']
                data_json = json.loads(row[json_column])
                
                redacted_data, is_pii = detector.process_record(data_json)
                
                writer.writerow({
                    'record_id': record_id,
                    'redacted_data_json': json.dumps(redacted_data),
                    'is_pii': is_pii
                })


if __name__ == "__main__":
    main()
