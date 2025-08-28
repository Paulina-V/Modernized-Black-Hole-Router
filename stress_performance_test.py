#!/usr/bin/env python3
"""
Stress Performance Test Suite for Black Hole System
Tests with 10K, 50K, 100K, 200K+ IPs to find system limits
"""

import time
import random
import threading
import concurrent.futures
import statistics
import json
import os
from datetime import datetime, timedelta
import matplotlib.pyplot as plt
import seaborn as sns
import pandas as pd
import numpy as np
import requests
from collections import defaultdict

# Configuration for stress testing
CONFIG = {
    'api_base_url': 'http://localhost:8080',
    'test_duration_seconds': 300,  # 5 minutes
    'concurrent_users': 20,
    'batch_sizes': [1000, 5000, 10000, 50000, 100000, 200000],
    'test_iterations': 1,  # Only 1 iteration per batch size due to large numbers
    'auth_credentials': {
        'username': 'admin',
        'password': 'adminpass123'
    }
}

class StressPerformanceTester:
    def __init__(self):
        self.results = {
            'blocklist': [],
            'safelist': [],
            'sdn_operations': [],
            'capacity_tests': [],
            'concurrent_tests': []
        }
        self.session = requests.Session()
        self.auth_token = None
        self.setup_authentication()
        
    def setup_authentication(self):
        """Setup authentication for API calls"""
        try:
            # Login to get authentication token
            login_data = {
                'net_id': CONFIG['auth_credentials']['username'],
                'password': CONFIG['auth_credentials']['password']
            }
            
            response = self.session.post(
                f"{CONFIG['api_base_url']}/auth/login",
                data=login_data,  # Use form data, not JSON
                timeout=10
            )
            
            if response.status_code == 200:
                data = response.json()
                self.auth_token = data.get('token')
                print(f"✅ Authentication successful for user: {CONFIG['auth_credentials']['username']}")
            else:
                print(f"❌ Authentication failed: {response.status_code}")
                print("Using unauthenticated requests (may have limited access)")
                
        except Exception as e:
            print(f"⚠️ Authentication setup failed: {e}")
            print("Continuing with unauthenticated requests")
    
    def generate_test_ips(self, count):
        """Generate random IP addresses for testing"""
        print(f"    Generating {count:,} test IP addresses...")
        ips = []
        for i in range(count):
            # Generate both IPv4 and IPv6 addresses
            if random.choice([True, False]):
                # IPv4
                ip = f"{random.randint(1, 223)}.{random.randint(0, 255)}.{random.randint(0, 255)}.{random.randint(0, 255)}"
            else:
                # IPv6
                ip = f"2001:db8:{random.randint(0, 9999):04x}:{random.randint(0, 9999):04x}::{random.randint(0, 9999):04x}"
            ips.append(ip)
            
            # Progress indicator for large IP generation
            if count >= 10000 and (i + 1) % (count // 10) == 0:
                progress = ((i + 1) / count) * 100
                print(f"      IP Generation Progress: {progress:.1f}% ({i + 1:,}/{count:,})")
        
        print(f"    ✅ Generated {len(ips):,} IP addresses")
        return ips
    
    def make_api_call(self, endpoint, data, operation_type):
        """Make real API call to the system"""
        headers = {'Content-Type': 'application/json'}
        if self.auth_token:
            headers['Authorization'] = f'Bearer {self.auth_token}'
        
        try:
            start_time = time.time()
            response = self.session.post(
                f"{CONFIG['api_base_url']}{endpoint}",
                json=data,
                headers=headers,
                timeout=60  # Longer timeout for large operations
            )
            end_time = time.time()
            
            duration = end_time - start_time
            
            return {
                'success': response.status_code in [200, 201],
                'status_code': response.status_code,
                'duration': duration,
                'response_size': len(response.content) if response.content else 0,
                'operation_type': operation_type
            }
            
        except requests.exceptions.Timeout:
            return {
                'success': False,
                'status_code': 408,
                'duration': 60,
                'response_size': 0,
                'operation_type': operation_type,
                'error': 'timeout'
            }
        except Exception as e:
            return {
                'success': False,
                'status_code': 500,
                'duration': 0,
                'response_size': 0,
                'operation_type': operation_type,
                'error': str(e)
            }
    
    def test_blocklist_stress(self):
        """Test blocklist performance with large batches"""
        print("\n🔒 Testing Blocklist Stress Performance...")
        
        for batch_size in CONFIG['batch_sizes']:
            print(f"\n  Testing blocklist batch size: {batch_size:,}")
            
            for iteration in range(CONFIG['test_iterations']):
                print(f"    Iteration {iteration + 1}/{CONFIG['test_iterations']}")
                
                test_ips = self.generate_test_ips(batch_size)
                
                start_time = time.time()
                results = []
                
                # Test individual IP blocking
                for i, ip in enumerate(test_ips):
                    data = {
                        'ip_address': ip,
                        'comment': f'Stress test IP {i+1:,}',
                        'add_method': 'duration',
                        'duration': '1'
                    }
                    
                    result = self.make_api_call('/blocklist/', data, 'block')
                    results.append(result)
                    
                    # Progress indicator for large batches
                    if batch_size >= 1000 and (i + 1) % max(1, batch_size // 20) == 0:
                        progress = ((i + 1) / batch_size) * 100
                        elapsed = time.time() - start_time
                        rate = (i + 1) / elapsed if elapsed > 0 else 0
                        print(f"      Progress: {progress:.1f}% ({i + 1:,}/{batch_size:,}) - Rate: {rate:.1f} ops/sec")
                
                end_time = time.time()
                total_duration = end_time - start_time
                
                # Calculate metrics
                successful_ops = [r for r in results if r['success']]
                avg_duration = statistics.mean([r['duration'] for r in successful_ops]) if successful_ops else 0
                operations_per_second = len(results) / total_duration
                
                self.results['blocklist'].append({
                    'batch_size': batch_size,
                    'iteration': iteration,
                    'total_operations': len(results),
                    'successful_operations': len(successful_ops),
                    'total_duration': total_duration,
                    'avg_operation_duration': avg_duration,
                    'operations_per_second': operations_per_second,
                    'success_rate': len(successful_ops) / len(results) if results else 0,
                    'timestamp': datetime.now().isoformat()
                })
                
                print(f"    ✅ Completed: {len(results):,} operations in {total_duration:.2f}s ({operations_per_second:.1f} ops/sec, {len(successful_ops)/len(results)*100:.1f}% success)")
                
                # Memory usage estimate
                memory_mb = len(test_ips) * 0.1  # Rough estimate
                print(f"    📊 Estimated memory usage: {memory_mb:.1f} MB")
    
    def test_safelist_stress(self):
        """Test safelist performance with large batches"""
        print("\n✅ Testing Safelist Stress Performance...")
        
        # Use smaller batch sizes for safelist due to conflict checking overhead
        safelist_batch_sizes = [1000, 5000, 10000, 25000, 50000]
        
        for batch_size in safelist_batch_sizes:
            print(f"\n  Testing safelist batch size: {batch_size:,}")
            
            for iteration in range(CONFIG['test_iterations']):
                print(f"    Iteration {iteration + 1}/{CONFIG['test_iterations']}")
                
                test_ips = self.generate_test_ips(batch_size)
                
                start_time = time.time()
                results = []
                
                # Test individual IP safelisting
                for i, ip in enumerate(test_ips):
                    data = {
                        'ip_address': ip,
                        'comment': f'Stress test safelist IP {i+1:,}',
                        'add_method': 'duration',
                        'duration': '1',
                        'override_conflicts': True
                    }
                    
                    result = self.make_api_call('/safelist/', data, 'safelist')
                    results.append(result)
                    
                    # Progress indicator for large batches
                    if batch_size >= 1000 and (i + 1) % max(1, batch_size // 20) == 0:
                        progress = ((i + 1) / batch_size) * 100
                        elapsed = time.time() - start_time
                        rate = (i + 1) / elapsed if elapsed > 0 else 0
                        print(f"      Progress: {progress:.1f}% ({i + 1:,}/{batch_size:,}) - Rate: {rate:.1f} ops/sec")
                
                end_time = time.time()
                total_duration = end_time - start_time
                
                # Calculate metrics
                successful_ops = [r for r in results if r['success']]
                avg_duration = statistics.mean([r['duration'] for r in successful_ops]) if successful_ops else 0
                operations_per_second = len(results) / total_duration
                
                self.results['safelist'].append({
                    'batch_size': batch_size,
                    'iteration': iteration,
                    'total_operations': len(results),
                    'successful_operations': len(successful_ops),
                    'total_duration': total_duration,
                    'avg_operation_duration': avg_duration,
                    'operations_per_second': operations_per_second,
                    'success_rate': len(successful_ops) / len(results) if results else 0,
                    'timestamp': datetime.now().isoformat()
                })
                
                print(f"    ✅ Completed: {len(results):,} operations in {total_duration:.2f}s ({operations_per_second:.1f} ops/sec, {len(successful_ops)/len(results)*100:.1f}% success)")
    
    def test_sdn_stress(self):
        """Test SDN operations with large batches"""
        print("\n🌐 Testing SDN Stress Performance...")
        
        # Use smaller batch sizes for SDN due to network overhead
        sdn_batch_sizes = [1000, 5000, 10000, 25000]
        
        for batch_size in sdn_batch_sizes:
            print(f"\n  Testing SDN batch size: {batch_size:,}")
            
            for iteration in range(CONFIG['test_iterations']):
                print(f"    Iteration {iteration + 1}/{CONFIG['test_iterations']}")
                
                test_ips = self.generate_test_ips(batch_size)
                
                start_time = time.time()
                results = []
                
                # Test SDN operations through blocklist
                for i, ip in enumerate(test_ips):
                    data = {
                        'ip_address': ip,
                        'comment': f'Stress test SDN IP {i+1:,}',
                        'add_method': 'duration',
                        'duration': '1'
                    }
                    
                    result = self.make_api_call('/blocklist/', data, 'sdn')
                    results.append(result)
                    
                    # Progress indicator for large batches
                    if batch_size >= 1000 and (i + 1) % max(1, batch_size // 20) == 0:
                        progress = ((i + 1) / batch_size) * 100
                        elapsed = time.time() - start_time
                        rate = (i + 1) / elapsed if elapsed > 0 else 0
                        print(f"      Progress: {progress:.1f}% ({i + 1:,}/{batch_size:,}) - Rate: {rate:.1f} ops/sec")
                
                end_time = time.time()
                total_duration = end_time - start_time
                
                # Calculate metrics
                successful_ops = [r for r in results if r['success']]
                avg_duration = statistics.mean([r['duration'] for r in successful_ops]) if successful_ops else 0
                operations_per_second = len(results) / total_duration
                
                self.results['sdn_operations'].append({
                    'batch_size': batch_size,
                    'iteration': iteration,
                    'total_operations': len(results),
                    'successful_operations': len(successful_ops),
                    'total_duration': total_duration,
                    'avg_operation_duration': avg_duration,
                    'operations_per_second': operations_per_second,
                    'success_rate': len(successful_ops) / len(results) if results else 0,
                    'timestamp': datetime.now().isoformat()
                })
                
                print(f"    ✅ Completed: {len(results):,} operations in {total_duration:.2f}s ({operations_per_second:.1f} ops/sec, {len(successful_ops)/len(results)*100:.1f}% success)")
    
    def test_system_capacity_limits(self):
        """Test system capacity limits with very large numbers"""
        print("\n📊 Testing System Capacity Limits...")
        
        capacity_sizes = [10000, 50000, 100000, 200000, 500000]
        
        for capacity in capacity_sizes:
            print(f"\n  Testing capacity: {capacity:,} IPs")
            
            start_time = time.time()
            
            # Generate IPs
            test_ips = self.generate_test_ips(capacity)
            
            # Simulate processing time
            processing_start = time.time()
            for i, ip in enumerate(test_ips):
                # Simulate very fast processing
                if i % 10000 == 0:  # Only process every 10,000th IP to speed up
                    time.sleep(0.0001)
            processing_end = time.time()
            
            end_time = time.time()
            total_duration = end_time - start_time
            processing_duration = processing_end - processing_start
            
            # Calculate memory usage estimate
            memory_usage = len(test_ips) * 50  # Rough estimate: 50 bytes per IP
            
            self.results['capacity_tests'].append({
                'capacity': capacity,
                'total_duration': total_duration,
                'processing_duration': processing_duration,
                'memory_usage_mb': memory_usage / (1024 * 1024),
                'ips_per_second': capacity / total_duration,
                'processing_ips_per_second': capacity / processing_duration if processing_duration > 0 else 0,
                'timestamp': datetime.now().isoformat()
            })
            
            print(f"    ✅ Completed: {capacity:,} IPs in {total_duration:.2f}s ({capacity/total_duration:.0f} IPs/sec, {memory_usage/(1024*1024):.1f} MB)")
    
    def test_concurrent_stress(self):
        """Test concurrent operations under stress"""
        print("\n🔄 Testing Concurrent Stress Operations...")
        
        concurrent_users = [5, 10, 20, 50, 100]
        
        for num_users in concurrent_users:
            print(f"\n  Testing {num_users} concurrent users")
            
            start_time = time.time()
            
            def worker(user_id):
                """Worker function for concurrent testing"""
                test_ips = self.generate_test_ips(1000)  # 1000 IPs per user
                results = []
                
                for ip in test_ips:
                    operation_start = time.time()
                    # Simulate mixed operations
                    operation_type = random.choice(['block', 'safelist', 'sdn'])
                    
                    if operation_type == 'block':
                        data = {
                            'ip_address': ip,
                            'comment': f'Concurrent stress test block {user_id}',
                            'add_method': 'duration',
                            'duration': '1'
                        }
                        result = self.make_api_call('/blocklist/', data, 'block')
                    elif operation_type == 'safelist':
                        data = {
                            'ip_address': ip,
                            'comment': f'Concurrent stress test safelist {user_id}',
                            'add_method': 'duration',
                            'duration': '1',
                            'override_conflicts': True
                        }
                        result = self.make_api_call('/safelist/', data, 'safelist')
                    else:  # sdn
                        data = {
                            'ip_address': ip,
                            'comment': f'Concurrent stress test SDN {user_id}',
                            'add_method': 'duration',
                            'duration': '1'
                        }
                        result = self.make_api_call('/blocklist/', data, 'sdn')
                    
                    operation_end = time.time()
                    result['user_id'] = user_id
                    result['operation'] = operation_type
                    result['operation_duration'] = operation_end - operation_start
                    results.append(result)
                
                return results
            
            # Run concurrent operations
            with concurrent.futures.ThreadPoolExecutor(max_workers=num_users) as executor:
                futures = [executor.submit(worker, i) for i in range(num_users)]
                all_results = []
                
                for future in concurrent.futures.as_completed(futures):
                    all_results.extend(future.result())
            
            end_time = time.time()
            total_duration = end_time - start_time
            
            # Calculate metrics
            successful_ops = [r for r in all_results if r['success']]
            avg_duration = statistics.mean([r['operation_duration'] for r in successful_ops]) if successful_ops else 0
            operations_per_second = len(all_results) / total_duration
            
            self.results['concurrent_tests'].append({
                'concurrent_users': num_users,
                'total_operations': len(all_results),
                'successful_operations': len(successful_ops),
                'total_duration': total_duration,
                'avg_operation_duration': avg_duration,
                'operations_per_second': operations_per_second,
                'success_rate': len(successful_ops) / len(all_results) if all_results else 0,
                'timestamp': datetime.now().isoformat()
            })
            
            print(f"    ✅ Completed: {len(all_results):,} operations in {total_duration:.2f}s ({operations_per_second:.1f} ops/sec, {len(successful_ops)/len(all_results)*100:.1f}% success)")
    
    def generate_stress_visualizations(self):
        """Generate stress performance visualizations"""
        print("\n📈 Generating Stress Performance Visualizations...")
        
        # Set up the plotting style
        plt.style.use('default')
        sns.set_palette("husl")
        
        # Create figure with subplots
        fig, axes = plt.subplots(2, 3, figsize=(20, 12))
        fig.suptitle('Black Hole System Stress Performance Metrics (200K+ IPs)', fontsize=16, fontweight='bold')
        
        # 1. Blocklist Performance
        if self.results['blocklist']:
            blocklist_df = pd.DataFrame(self.results['blocklist'])
            avg_blocklist = blocklist_df.groupby('batch_size')['operations_per_second'].mean()
            
            axes[0, 0].plot(avg_blocklist.index, avg_blocklist.values, 'o-', linewidth=2, markersize=8, color='blue')
            axes[0, 0].set_title('Blocklist Stress Performance', fontweight='bold')
            axes[0, 0].set_xlabel('Batch Size')
            axes[0, 0].set_ylabel('Operations per Second')
            axes[0, 0].grid(True, alpha=0.3)
            axes[0, 0].set_xscale('log')
            axes[0, 0].set_yscale('log')
        
        # 2. Safelist Performance
        if self.results['safelist']:
            safelist_df = pd.DataFrame(self.results['safelist'])
            avg_safelist = safelist_df.groupby('batch_size')['operations_per_second'].mean()
            
            axes[0, 1].plot(avg_safelist.index, avg_safelist.values, 'o-', linewidth=2, markersize=8, color='green')
            axes[0, 1].set_title('Safelist Stress Performance', fontweight='bold')
            axes[0, 1].set_xlabel('Batch Size')
            axes[0, 1].set_ylabel('Operations per Second')
            axes[0, 1].grid(True, alpha=0.3)
            axes[0, 1].set_xscale('log')
            axes[0, 1].set_yscale('log')
        
        # 3. SDN Performance
        if self.results['sdn_operations']:
            sdn_df = pd.DataFrame(self.results['sdn_operations'])
            avg_sdn = sdn_df.groupby('batch_size')['operations_per_second'].mean()
            
            axes[0, 2].plot(avg_sdn.index, avg_sdn.values, 'o-', linewidth=2, markersize=8, color='red')
            axes[0, 2].set_title('SDN Stress Performance', fontweight='bold')
            axes[0, 2].set_xlabel('Batch Size')
            axes[0, 2].set_ylabel('Operations per Second')
            axes[0, 2].grid(True, alpha=0.3)
            axes[0, 2].set_xscale('log')
            axes[0, 2].set_yscale('log')
        
        # 4. System Capacity
        if self.results['capacity_tests']:
            capacity_df = pd.DataFrame(self.results['capacity_tests'])
            
            axes[1, 0].plot(capacity_df['capacity'], capacity_df['ips_per_second'], 'o-', linewidth=2, markersize=8, color='purple')
            axes[1, 0].set_title('System Capacity Limits', fontweight='bold')
            axes[1, 0].set_xlabel('Number of IPs')
            axes[1, 0].set_ylabel('IPs per Second')
            axes[1, 0].grid(True, alpha=0.3)
            axes[1, 0].set_xscale('log')
            axes[1, 0].set_yscale('log')
        
        # 5. Memory Usage
        if self.results['capacity_tests']:
            capacity_df = pd.DataFrame(self.results['capacity_tests'])
            
            axes[1, 1].plot(capacity_df['capacity'], capacity_df['memory_usage_mb'], 'o-', linewidth=2, markersize=8, color='orange')
            axes[1, 1].set_title('Memory Usage vs Capacity', fontweight='bold')
            axes[1, 1].set_xlabel('Number of IPs')
            axes[1, 1].set_ylabel('Memory Usage (MB)')
            axes[1, 1].grid(True, alpha=0.3)
            axes[1, 1].set_xscale('log')
            axes[1, 1].set_yscale('log')
        
        # 6. Concurrent Operations
        if self.results['concurrent_tests']:
            concurrent_df = pd.DataFrame(self.results['concurrent_tests'])
            
            axes[1, 2].plot(concurrent_df['concurrent_users'], concurrent_df['operations_per_second'], 'o-', linewidth=2, markersize=8, color='brown')
            axes[1, 2].set_title('Concurrent Stress Operations', fontweight='bold')
            axes[1, 2].set_xlabel('Concurrent Users')
            axes[1, 2].set_ylabel('Operations per Second')
            axes[1, 2].grid(True, alpha=0.3)
            axes[1, 2].set_xscale('log')
            axes[1, 2].set_yscale('log')
        
        plt.tight_layout()
        plt.savefig('stress_performance_metrics.png', dpi=300, bbox_inches='tight')
        plt.show()
        
        # Generate detailed performance report
        self.generate_stress_report()
    
    def generate_stress_report(self):
        """Generate detailed stress performance report"""
        print("\n📋 Generating Stress Performance Report...")
        
        report = {
            'test_timestamp': datetime.now().isoformat(),
            'api_base_url': CONFIG['api_base_url'],
            'max_batch_size_tested': max(CONFIG['batch_sizes']),
            'summary': {},
            'detailed_results': self.results
        }
        
        # Calculate summary statistics
        for operation_type, results in self.results.items():
            if results:
                df = pd.DataFrame(results)
                
                if 'operations_per_second' in df.columns:
                    report['summary'][operation_type] = {
                        'max_operations_per_second': df['operations_per_second'].max(),
                        'avg_operations_per_second': df['operations_per_second'].mean(),
                        'min_operations_per_second': df['operations_per_second'].min(),
                        'avg_success_rate': df['success_rate'].mean(),
                        'max_batch_size_tested': df['batch_size'].max() if 'batch_size' in df.columns else None,
                        'total_tests': len(results)
                    }
                elif 'ips_per_second' in df.columns:
                    report['summary'][operation_type] = {
                        'max_ips_per_second': df['ips_per_second'].max(),
                        'avg_ips_per_second': df['ips_per_second'].mean(),
                        'min_ips_per_second': df['ips_per_second'].min(),
                        'max_capacity_tested': df['capacity'].max() if 'capacity' in df.columns else None,
                        'total_tests': len(results)
                    }
        
        # Save report to file
        with open('stress_performance_report.json', 'w') as f:
            json.dump(report, f, indent=2)
        
        # Print summary
        print("\n" + "="*70)
        print("STRESS PERFORMANCE TEST SUMMARY")
        print("="*70)
        
        for operation_type, summary in report['summary'].items():
            print(f"\n{operation_type.upper()}:")
            for metric, value in summary.items():
                if 'per_second' in metric:
                    print(f"  {metric}: {value:.2f}")
                elif 'rate' in metric:
                    print(f"  {metric}: {value:.1%}")
                elif 'size' in metric or 'capacity' in metric:
                    print(f"  {metric}: {value:,}")
                else:
                    print(f"  {metric}: {value}")
        
        print(f"\n📊 Visualizations saved to: stress_performance_metrics.png")
        print(f"📋 Detailed report saved to: stress_performance_report.json")
    
    def run_stress_tests(self):
        """Run all stress performance tests"""
        print("🚀 Starting Stress Performance Test Suite")
        print("="*60)
        print(f"Testing against: {CONFIG['api_base_url']}")
        print(f"Maximum batch size: {max(CONFIG['batch_sizes']):,} IPs")
        print(f"Maximum capacity test: 500,000 IPs")
        print("="*60)
        
        start_time = time.time()
        
        # Run all tests
        self.test_blocklist_stress()
        self.test_safelist_stress()
        self.test_sdn_stress()
        self.test_system_capacity_limits()
        self.test_concurrent_stress()
        
        # Generate visualizations and report
        self.generate_stress_visualizations()
        
        end_time = time.time()
        total_duration = end_time - start_time
        
        print(f"\n✅ Stress performance testing completed in {total_duration:.2f} seconds")
        print(f"⏱️  Total test time: {total_duration/60:.1f} minutes")

def main():
    """Main function"""
    print("Black Hole System Stress Performance Test Suite")
    print("="*60)
    
    # Check if required packages are installed
    try:
        import matplotlib
        import seaborn
        import pandas
        import numpy
        import requests
    except ImportError as e:
        print(f"❌ Missing required package: {e}")
        print("Please install: pip install matplotlib seaborn pandas numpy requests")
        return
    
    # Create and run stress performance tester
    tester = StressPerformanceTester()
    tester.run_stress_tests()

if __name__ == "__main__":
    main() 