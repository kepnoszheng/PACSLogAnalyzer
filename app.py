from flask import Flask, render_template, request, jsonify
import re
import json
import os
from datetime import datetime

app = Flask(__name__)

ERROR_KNOWLEDGE_BASE = {
    'dicom_timeout': {
        'keywords': ['timeout', 'timed out', '连接超时', '传输超时'],
        'severity': 'warning',
        'category': 'DICOM传输',
        'causes': [
            '网络延迟或不稳定',
            '对方服务器响应慢',
            '防火墙阻断连接',
            'DICOM端口被占用'
        ],
        'solutions': [
            '检查网络连接稳定性',
            '增加超时时间配置',
            '检查防火墙规则，确保DICOM端口开放',
            '确认对方服务器状态',
            '检查是否有IP冲突'
        ]
    },
    'dicom_connection_refused': {
        'keywords': ['connection refused', '连接被拒绝', 'ECONNREFUSED'],
        'severity': 'error',
        'category': 'DICOM连接',
        'causes': [
            '目标服务器未启动',
            '端口号配置错误',
            '服务未监听该端口',
            '防火墙阻断'
        ],
        'solutions': [
            '确认目标服务器已启动',
            '检查端口号配置是否正确',
            '检查服务状态，确认服务已启动',
            '检查防火墙规则',
            '使用telnet测试端口连通性'
        ]
    },
    'dicom_scp_failed': {
        'keywords': ['SCP', 'store failed', '存储失败', 'archive failed'],
        'severity': 'error',
        'category': '影像存储',
        'causes': [
            '存储空间不足',
            '权限不足',
            '存储路径不存在',
            '存储服务异常'
        ],
        'solutions': [
            '检查存储磁盘空间',
            '检查目录权限',
            '确认存储路径存在',
            '重启存储服务',
            '检查磁盘健康状态'
        ]
    },
    'database_connection': {
        'keywords': ['database', '数据库', 'connection failed', '连接失败', 'SQL', 'ORA-', 'MySQL', 'SQLServer'],
        'severity': 'critical',
        'category': '数据库',
        'causes': [
            '数据库服务未启动',
            '连接字符串配置错误',
            '数据库连接池满',
            '网络问题导致连接中断'
        ],
        'solutions': [
            '确认数据库服务已启动',
            '检查连接字符串配置',
            '检查数据库连接池配置',
            '查看数据库日志',
            '尝试重启数据库连接'
        ]
    },
    'memory_error': {
        'keywords': ['out of memory', 'OOM', '内存不足', 'heap', '堆内存'],
        'severity': 'critical',
        'category': '系统资源',
        'causes': [
            '内存泄漏',
            '并发请求过多',
            'JVM堆内存配置过小',
            '大文件处理'
        ],
        'solutions': [
            '增加JVM堆内存配置',
            '检查是否存在内存泄漏',
            '优化并发处理逻辑',
            '限制单次处理的数据量',
            '监控系统内存使用'
        ]
    },
    'disk_full': {
        'keywords': ['disk full', '磁盘满', 'no space left', '存储空间不足'],
        'severity': 'critical',
        'category': '系统资源',
        'causes': [
            '磁盘空间不足',
            '日志文件过大',
            '临时文件未清理',
            '归档任务未执行'
        ],
        'solutions': [
            '清理磁盘空间，删除不需要的文件',
            '清理历史日志文件',
            '执行数据库归档任务',
            '扩展磁盘空间',
            '配置日志轮转'
        ]
    },
    'permission_denied': {
        'keywords': ['permission denied', '权限不足', 'access denied', '拒绝访问'],
        'severity': 'error',
        'category': '权限配置',
        'causes': [
            '文件权限配置错误',
            '运行用户不正确',
            'SELinux/AppArmor限制',
            '目录权限不足'
        ],
        'solutions': [
            '检查文件权限设置',
            '确认运行服务用户',
            '检查SELinux/AppArmor配置',
            '修改目录权限为755或775',
            '检查用户组配置'
        ]
    },
    'service_failed': {
        'keywords': ['service failed', '服务启动失败', 'start failed', 'failed to start', '服务异常停止'],
        'severity': 'critical',
        'category': '服务管理',
        'causes': [
            '配置文件错误',
            '端口被占用',
            '依赖服务未启动',
            '启动脚本错误'
        ],
        'solutions': [
            '检查配置文件语法',
            '检查端口占用情况',
            '确认依赖服务已启动',
            '查看详细错误日志',
            '检查启动脚本'
        ]
    },
    'network_error': {
        'keywords': ['network', '网络', 'socket', 'connect failed', '连接失败'],
        'severity': 'error',
        'category': '网络问题',
        'causes': [
            '网络中断',
            'DNS解析失败',
            '路由不可达',
            '防火墙阻断'
        ],
        'solutions': [
            '检查网络连接',
            '检查DNS配置',
            '使用ping/traceroute排查',
            '检查防火墙规则',
            '检查路由表'
        ]
    },
    'hl7_error': {
        'keywords': ['HL7', 'hl7', 'message parse', '消息解析', 'ADT', 'ORM'],
        'severity': 'warning',
        'category': 'HL7集成',
        'causes': [
            'HL7消息格式错误',
            '字段值不符合规范',
            'ACK确认失败',
            '消息丢失'
        ],
        'solutions': [
            '检查HL7消息格式',
            '验证字段值',
            '检查ACK配置',
            '启用HL7日志详细模式',
            '检查HIS/RIS系统'
        ]
    },
    'worklist_error': {
        'keywords': ['worklist', '工作列表', 'MWL', 'modality worklist'],
        'severity': 'warning',
        'category': 'Worklist服务',
        'causes': [
            'Worklist服务未启动',
            '数据库查询失败',
            '配置错误',
            '患者信息不完整'
        ],
        'solutions': [
            '检查Worklist服务状态',
            '检查数据库连接',
            '验证Worklist配置',
            '检查患者信息完整性',
            '查看服务日志'
        ]
    },
    'print_error': {
        'keywords': ['print', '打印', 'film', '胶片', 'DICOM print'],
        'severity': 'warning',
        'category': '打印服务',
        'causes': [
            '打印机未连接',
            '打印队列满',
            '胶片规格不匹配',
            '打印服务器异常'
        ],
        'solutions': [
            '检查打印机连接',
            '清空打印队列',
            '确认胶片规格配置',
            '重启打印服务',
            '检查打印机状态'
        ]
    },
    'archive_error': {
        'keywords': ['archive', '归档', 'backup', '备份', 'migration'],
        'severity': 'warning',
        'category': '归档管理',
        'causes': [
            '归档目标不可用',
            '归档任务冲突',
            '存储介质故障',
            '归档策略配置错误'
        ],
        'solutions': [
            '检查归档存储状态',
            '检查是否有冲突任务',
            '检查存储介质健康',
            '验证归档策略',
            '手动触发归档任务'
        ]
    },
    'authentication_error': {
        'keywords': ['auth', '认证', 'login', '登录', 'password', '密码', 'token'],
        'severity': 'warning',
        'category': '认证授权',
        'causes': [
            '用户名密码错误',
            'Token过期',
            '账户被锁定',
            '认证服务异常'
        ],
        'solutions': [
            '确认用户名密码正确',
            '重新获取Token',
            '联系管理员解锁账户',
            '检查认证服务状态',
            '清除浏览器缓存'
        ]
    },
    'sync_error': {
        'keywords': ['sync', '同步', 'sync failed', '同步失败'],
        'severity': 'warning',
        'category': '数据同步',
        'causes': [
            '同步目标不可达',
            '数据冲突',
            '网络中断',
            '同步配置错误'
        ],
        'solutions': [
            '检查同步目标状态',
            '处理数据冲突',
            '检查网络连接',
            '验证同步配置',
            '手动触发同步'
        ]
    }
}

CUSTOM_RULES = []

def parse_log_line(line):
    patterns = [
        r'(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2})',  # 2024-01-01 10:00:00
        r'(\d{2}/\d{2}/\d{4}\s+\d{2}:\d{2}:\d{2})',  # 01/01/2024 10:00:00
        r'\[(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2})\]',  # [2024-01-01 10:00:00]
        r'(\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})',  # Jan  1 10:00:00
    ]
    
    timestamp = None
    for pattern in patterns:
        match = re.search(pattern, line)
        if match:
            timestamp = match.group(1)
            break
    
    level = 'INFO'
    if re.search(r'\bERROR\b|\bFATAL\b|\bCRITICAL\b', line, re.IGNORECASE):
        level = 'ERROR'
    elif re.search(r'\bWARN(?:ING)?\b', line, re.IGNORECASE):
        level = 'WARNING'
    elif re.search(r'\bDEBUG\b', line, re.IGNORECASE):
        level = 'DEBUG'
    
    error_type = None
    matched_rule = None
    
    for rule_id, rule in ERROR_KNOWLEDGE_BASE.items():
        for keyword in rule['keywords']:
            if keyword.lower() in line.lower():
                error_type = rule_id
                matched_rule = rule
                break
        if error_type:
            break
    
    for custom_rule in CUSTOM_RULES:
        if custom_rule['pattern'] in line:
            error_type = 'custom_' + custom_rule['id']
            matched_rule = custom_rule
            break
    
    return {
        'timestamp': timestamp,
        'level': level,
        'message': line,
        'error_type': error_type,
        'error_info': matched_rule
    }

def analyze_log_content(content):
    lines = content.split('\n')
    parsed_lines = []
    error_summary = {}
    
    for line in lines:
        if line.strip():
            parsed = parse_log_line(line)
            parsed_lines.append(parsed)
            
            if parsed['error_type']:
                if parsed['error_type'] not in error_summary:
                    error_summary[parsed['error_type']] = {
                        'count': 0,
                        'info': parsed['error_info'],
                        'examples': []
                    }
                error_summary[parsed['error_type']]['count'] += 1
                if len(error_summary[parsed['error_type']]['examples']) < 3:
                    error_summary[parsed['error_type']]['examples'].append({
                        'timestamp': parsed['timestamp'],
                        'message': parsed['message'][:200]
                    })
    
    error_lines = [p for p in parsed_lines if p['level'] in ['ERROR', 'WARNING']]
    
    return {
        'total_lines': len(lines),
        'error_count': len([p for p in parsed_lines if p['level'] == 'ERROR']),
        'warning_count': len([p for p in parsed_lines if p['level'] == 'WARNING']),
        'analyzed_lines': error_lines[:50],
        'error_summary': error_summary,
        'statistics': {
            'by_level': {
                'ERROR': len([p for p in parsed_lines if p['level'] == 'ERROR']),
                'WARNING': len([p for p in parsed_lines if p['level'] == 'WARNING']),
                'INFO': len([p for p in parsed_lines if p['level'] == 'INFO']),
                'DEBUG': len([p for p in parsed_lines if p['level'] == 'DEBUG'])
            },
            'by_category': {}
        }
    }

def generate_report(analysis_result):
    report = []
    report.append("=" * 60)
    report.append("PACS日志分析报告")
    report.append("=" * 60)
    report.append(f"生成时间: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    report.append("")
    
    report.append("【统计概览】")
    report.append(f"总日志行数: {analysis_result['total_lines']}")
    report.append(f"错误数: {analysis_result['error_count']}")
    report.append(f"警告数: {analysis_result['warning_count']}")
    report.append("")
    
    if analysis_result['error_summary']:
        report.append("【问题分析】")
        for error_type, data in sorted(analysis_result['error_summary'].items(), key=lambda x: x[1]['count'], reverse=True):
            if data['info']:
                report.append(f"\n▶ {data['info']['category']} ({data['count']}次)")
                report.append(f"  可能原因:")
                for i, cause in enumerate(data['info']['causes'], 1):
                    report.append(f"    {i}. {cause}")
                report.append(f"  建议解决方案:")
                for i, solution in enumerate(data['info']['solutions'], 1):
                    report.append(f"    {i}. {solution}")
            else:
                report.append(f"\n▶ 自定义错误: {error_type} ({data['count']}次)")
    else:
        report.append("【分析结果】")
        report.append("未检测到已知错误模式")
    
    report.append("")
    report.append("=" * 60)
    report.append("报告结束")
    report.append("=" * 60)
    
    return '\n'.join(report)

@app.route('/')
def index():
    return render_template('index.html')

@app.route('/api/analyze', methods=['POST'])
def analyze():
    data = request.json
    content = data.get('content', '')
    
    if not content.strip():
        return jsonify({'success': False, 'error': '日志内容为空'})
    
    analysis = analyze_log_content(content)
    report = generate_report(analysis)
    
    return jsonify({
        'success': True,
        'analysis': analysis,
        'report': report
    })

@app.route('/api/upload', methods=['POST'])
def upload():
    if 'file' not in request.files:
        return jsonify({'success': False, 'error': '没有文件'})
    
    file = request.files['file']
    if file.filename == '':
        return jsonify({'success': False, 'error': '没有选择文件'})
    
    content = file.read().decode('utf-8', errors='ignore')
    analysis = analyze_log_content(content)
    report = generate_report(analysis)
    
    return jsonify({
        'success': True,
        'filename': file.filename,
        'analysis': analysis,
        'report': report
    })

@app.route('/api/knowledge_base', methods=['GET'])
def get_knowledge_base():
    return jsonify({
        'success': True,
        'rules': list(ERROR_KNOWLEDGE_BASE.keys()),
        'custom_rules': CUSTOM_RULES
    })

@app.route('/api/custom_rules', methods=['POST'])
def add_custom_rule():
    data = request.json
    rule = {
        'id': str(datetime.now().timestamp()),
        'name': data.get('name', '自定义规则'),
        'pattern': data.get('pattern', ''),
        'category': data.get('category', '自定义'),
        'causes': data.get('causes', []),
        'solutions': data.get('solutions', [])
    }
    CUSTOM_RULES.append(rule)
    return jsonify({'success': True, 'rule': rule})

@app.route('/api/custom_rules/<rule_id>', methods=['DELETE'])
def delete_custom_rule(rule_id):
    global CUSTOM_RULES
    CUSTOM_RULES = [r for r in CUSTOM_RULES if r['id'] != rule_id]
    return jsonify({'success': True})

if __name__ == '__main__':
    app.run(debug=True, port=5007)