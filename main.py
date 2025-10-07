import tkinter as tk
from tkinter import ttk, messagebox
import time
from concurrent.futures import ThreadPoolExecutor

# S-DES算法核心参数
# 初始置换(IP)表
IP_TABLE = [2, 6, 3, 1, 4, 8, 5, 7]
# 初始逆置换(IP^-1)表
IP_INV_TABLE = [4, 1, 3, 5, 7, 2, 8, 6]
# P10置换表
P10_TABLE = [3, 5, 2, 7, 4, 10, 1, 9, 8, 6]
# P8置换表
P8_TABLE = [6, 3, 7, 4, 8, 5, 10, 9]
# 扩展置换(E/P)表
EP_TABLE = [4, 1, 2, 3, 2, 3, 4, 1]
# P4置换表
P4_TABLE = [2, 4, 3, 1]
# S盒1
S1_BOX = [
    [1, 0, 3, 2],
    [3, 2, 1, 0],
    [0, 2, 1, 3],
    [3, 1, 3, 2]
]
# S盒2
S2_BOX = [
    [0, 1, 2, 3],
    [2, 0, 1, 3],
    [3, 0, 1, 0],
    [2, 1, 0, 3]
]


def permute(input_bits, permutation_table):
    """
    根据置换表对输入比特进行置换
    :param input_bits: 输入的比特列表
    :param permutation_table: 置换表
    :return: 置换后的比特列表
    """
    return [input_bits[i - 1] for i in permutation_table]


def left_shift(bits, shift_amount):
    """
    对输入比特进行左移操作
    :param bits: 输入的比特列表
    :param shift_amount: 左移的位数
    :return: 左移后的比特列表
    """
    return bits[shift_amount:] + bits[:shift_amount]


def generate_subkeys(key):
    """
    生成两个子密钥k1和k2
    :param key: 10位比特的密钥
    :return: 两个8位的子密钥k1和k2
    """
    # 应用P10置换
    p10_result = permute(key, P10_TABLE)

    # 分为左右两部分，各5位
    left_half = p10_result[:5]
    right_half = p10_result[5:]

    # 第一次左移1位
    left_shift1 = left_shift(left_half, 1)
    right_shift1 = left_shift(right_half, 1)

    # 合并后应用P8置换生成k1
    k1 = permute(left_shift1 + right_shift1, P8_TABLE)

    # 第二次左移2位
    left_shift2 = left_shift(left_shift1, 2)
    right_shift2 = left_shift(right_shift1, 2)

    # 合并后应用P8置换生成k2
    k2 = permute(left_shift2 + right_shift2, P8_TABLE)

    return k1, k2


def s_box_substitution(bits, s_box):
    """
    S盒替换
    :param bits: 4位输入比特
    :param s_box: 要使用的S盒
    :return: 2位输出比特
    """
    # 计算行索引(第1位和第4位)
    row = bits[0] * 2 + bits[3]
    # 计算列索引(第2位和第3位)
    col = bits[1] * 2 + bits[2]
    # 从S盒中获取值并转换为2位比特
    value = s_box[row][col]
    return [(value >> 1) & 1, value & 1]


def f_function(right_half, subkey):
    """
    Feistel轮函数
    :param right_half: 右半部分4位比特
    :param subkey: 8位的子密钥
    :return: 处理后的4位比特
    """
    # 扩展置换为8位
    expanded = permute(right_half, EP_TABLE)

    # 与子密钥异或
    xor_result = [expanded[i] ^ subkey[i] for i in range(8)]

    # 分为两部分，分别通过S盒
    left_s = xor_result[:4]
    right_s = xor_result[4:]

    s1_output = s_box_substitution(left_s, S1_BOX)
    s2_output = s_box_substitution(right_s, S2_BOX)

    # 合并后应用P4置换
    return permute(s1_output + s2_output, P4_TABLE)


def s_des_encrypt(plaintext, key):
    """
    使用S-DES算法加密8位明文
    :param plaintext: 8位明文比特列表
    :param key: 10位密钥比特列表
    :return: 8位密文比特列表
    """
    # 生成子密钥
    k1, k2 = generate_subkeys(key)

    # 初始置换
    ip_result = permute(plaintext, IP_TABLE)

    # 分为左右两部分
    left = ip_result[:4]
    right = ip_result[4:]

    # 第一轮Feistel
    f_result = f_function(right, k1)
    new_left = [left[i] ^ f_result[i] for i in range(4)]
    new_right = right

    # 交换左右部分
    left, right = new_right, new_left

    # 第二轮Feistel
    f_result = f_function(right, k2)
    new_left = [left[i] ^ f_result[i] for i in range(4)]
    new_right = right

    # 合并后应用初始逆置换
    pre_output = new_left + new_right
    ciphertext = permute(pre_output, IP_INV_TABLE)

    return ciphertext


def s_des_decrypt(ciphertext, key):
    """
    使用S-DES算法解密密文
    :param ciphertext: 8位密文比特列表
    :param key: 10位密钥比特列表
    :return: 8位明文比特列表
    """
    # 解密过程与加密类似，但子密钥使用顺序相反
    k1, k2 = generate_subkeys(key)

    # 初始置换
    ip_result = permute(ciphertext, IP_TABLE)

    # 分为左右两部分
    left = ip_result[:4]
    right = ip_result[4:]

    # 第一轮Feistel，使用k2
    f_result = f_function(right, k2)
    new_left = [left[i] ^ f_result[i] for i in range(4)]
    new_right = right

    # 交换左右部分
    left, right = new_right, new_left

    # 第二轮Feistel，使用k1
    f_result = f_function(right, k1)
    new_left = [left[i] ^ f_result[i] for i in range(4)]
    new_right = right

    # 合并后应用初始逆置换
    pre_output = new_left + new_right
    plaintext = permute(pre_output, IP_INV_TABLE)

    return plaintext


def ascii_to_bits(text):
    """
    将ASCII字符串转换为比特列表
    :param text: 输入的ASCII字符串
    :return: 对应的比特列表
    """
    bits = []
    for char in text:
        # 每个字符转换为8位二进制
        char_bits = [int(bit) for bit in format(ord(char), '08b')]
        bits.extend(char_bits)
    return bits


def bits_to_ascii(bits):
    """
    将比特列表转换为ASCII字符串
    :param bits: 输入的比特列表
    :return: 对应的ASCII字符串
    """
    text = ""
    # 确保比特数是8的倍数
    if len(bits) % 8 != 0:
        raise ValueError("比特数必须是8的倍数")

    for i in range(0, len(bits), 8):
        # 每8位转换为一个字符
        byte = bits[i:i + 8]
        char = chr(int(''.join(map(str, byte)), 2))
        text += char
    return text


def encrypt_string(text, key):
    """
    加密ASCII字符串
    :param text: 输入的ASCII字符串
    :param key: 10位密钥比特列表
    :return: 加密后的ASCII字符串
    """
    plaintext_bits = ascii_to_bits(text)
    ciphertext_bits = []

    # 按8位分组加密
    for i in range(0, len(plaintext_bits), 8):
        group = plaintext_bits[i:i + 8]
        # 如果最后一组不足8位，补0
        if len(group) < 8:
            group += [0] * (8 - len(group))
        encrypted_group = s_des_encrypt(group, key)
        ciphertext_bits.extend(encrypted_group)

    return bits_to_ascii(ciphertext_bits)


def decrypt_string(text, key):
    """
    解密ASCII字符串
    :param text: 加密后的ASCII字符串
    :param key: 10位密钥比特列表
    :return: 解密后的ASCII字符串
    """
    ciphertext_bits = ascii_to_bits(text)
    plaintext_bits = []

    # 按8位分组解密
    for i in range(0, len(ciphertext_bits), 8):
        group = ciphertext_bits[i:i + 8]
        # 如果最后一组不足8位，补0
        if len(group) < 8:
            group += [0] * (8 - len(group))
        decrypted_group = s_des_decrypt(group, key)
        plaintext_bits.extend(decrypted_group)

    return bits_to_ascii(plaintext_bits)


def brute_force_crack(plaintext, ciphertext, max_workers=8):
    """
    暴力破解S-DES密钥
    :param plaintext: 明文(比特列表)
    :param ciphertext: 密文(比特列表)
    :param max_workers: 线程数
    :return: 找到的密钥列表
    """
    start_time = time.time()
    found_keys = []
    key_space = range(0, 2 ** 10)  # 10位密钥，共1024种可能

    def try_key(key_int):
        # 将整数转换为10位比特列表
        key = [int(bit) for bit in format(key_int, '010b')]
        # 尝试加密
        encrypted = s_des_encrypt(plaintext, key)
        if encrypted == ciphertext:
            return key
        return None

    # 使用线程池加速破解
    with ThreadPoolExecutor(max_workers=max_workers) as executor:
        # 提交所有任务
        futures = [executor.submit(try_key, key_int) for key_int in key_space]

        # 检查结果
        for future in futures:
            result = future.result()
            if result is not None:
                found_keys.append(result)

    end_time = time.time()
    print(f"暴力破解完成，耗时: {end_time - start_time:.4f}秒")
    return found_keys


def analyze_key_collisions(plaintext):
    """
    分析密钥碰撞情况
    :param plaintext: 用于测试的明文(比特列表)
    :return: 碰撞结果字典，密文 -> 产生该密文的密钥列表
    """
    collision_map = {}
    key_space = range(0, 2 ** 10)

    for key_int in key_space:
        key = [int(bit) for bit in format(key_int, '010b')]
        ciphertext = tuple(s_des_encrypt(plaintext, key))  # 转换为元组以便作为字典键

        if ciphertext not in collision_map:
            collision_map[ciphertext] = []
        collision_map[ciphertext].append(key)

    # 过滤出有碰撞的条目
    collision_results = {k: v for k, v in collision_map.items() if len(v) > 1}
    return collision_results


class SDesGUI:
    """S-DES算法的图形用户界面"""

    def __init__(self, root):
        self.root = root
        self.root.title("S-DES加密算法")
        self.root.geometry("600x500")
        self.root.resizable(True, True)

        # 创建标签页
        self.tab_control = ttk.Notebook(root)

        # 加密解密标签页
        self.tab_encrypt = ttk.Frame(self.tab_control)
        # 暴力破解标签页
        self.tab_brute_force = ttk.Frame(self.tab_control)
        # 密钥碰撞分析标签页
        self.tab_collision = ttk.Frame(self.tab_control)

        self.tab_control.add(self.tab_encrypt, text="加密/解密")
        self.tab_control.add(self.tab_brute_force, text="暴力破解")
        self.tab_control.add(self.tab_collision, text="密钥碰撞分析")

        self.tab_control.pack(expand=1, fill="both")

        # 初始化各个标签页
        self.init_encrypt_tab()
        self.init_brute_force_tab()
        self.init_collision_tab()

    def init_encrypt_tab(self):
        """初始化加密解密标签页"""
        # 明文输入
        ttk.Label(self.tab_encrypt, text="明文 (ASCII字符串):").grid(row=0, column=0, padx=5, pady=5, sticky="w")
        self.plaintext_entry = ttk.Entry(self.tab_encrypt, width=50)
        self.plaintext_entry.grid(row=0, column=1, padx=5, pady=5)

        # 密钥输入 (10位二进制)
        ttk.Label(self.tab_encrypt, text="密钥 (10位二进制):").grid(row=1, column=0, padx=5, pady=5, sticky="w")
        self.key_entry = ttk.Entry(self.tab_encrypt, width=50)
        self.key_entry.grid(row=1, column=1, padx=5, pady=5)
        self.key_entry.insert(0, "1010000010")  # 默认密钥

        # 密文显示
        ttk.Label(self.tab_encrypt, text="密文 (ASCII字符串):").grid(row=2, column=0, padx=5, pady=5, sticky="w")
        self.ciphertext_entry = ttk.Entry(self.tab_encrypt, width=50)
        self.ciphertext_entry.grid(row=2, column=1, padx=5, pady=5)

        # 解密结果显示
        ttk.Label(self.tab_encrypt, text="解密结果:").grid(row=3, column=0, padx=5, pady=5, sticky="w")
        self.decrypt_entry = ttk.Entry(self.tab_encrypt, width=50)
        self.decrypt_entry.grid(row=3, column=1, padx=5, pady=5)

        # 按钮
        button_frame = ttk.Frame(self.tab_encrypt)
        button_frame.grid(row=4, column=0, columnspan=2, pady=10)

        ttk.Button(button_frame, text="加密", command=self.perform_encrypt).pack(side=tk.LEFT, padx=10)
        ttk.Button(button_frame, text="解密", command=self.perform_decrypt).pack(side=tk.LEFT, padx=10)
        ttk.Button(button_frame, text="清除", command=self.clear_encrypt_fields).pack(side=tk.LEFT, padx=10)

    def init_brute_force_tab(self):
        """初始化暴力破解标签页"""
        # 明文输入
        ttk.Label(self.tab_brute_force, text="明文 (8位二进制):").grid(row=0, column=0, padx=5, pady=5, sticky="w")
        self.bf_plaintext_entry = ttk.Entry(self.tab_brute_force, width=50)
        self.bf_plaintext_entry.grid(row=0, column=1, padx=5, pady=5)
        self.bf_plaintext_entry.insert(0, "00000000")

        # 密文输入
        ttk.Label(self.tab_brute_force, text="密文 (8位二进制):").grid(row=1, column=0, padx=5, pady=5, sticky="w")
        self.bf_ciphertext_entry = ttk.Entry(self.tab_brute_force, width=50)
        self.bf_ciphertext_entry.grid(row=1, column=1, padx=5, pady=5)

        # 结果显示
        ttk.Label(self.tab_brute_force, text="找到的密钥:").grid(row=2, column=0, padx=5, pady=5, sticky="nw")
        self.bf_result_text = tk.Text(self.tab_brute_force, width=40, height=10)
        self.bf_result_text.grid(row=2, column=1, padx=5, pady=5)

        # 按钮
        ttk.Button(self.tab_brute_force, text="开始暴力破解", command=self.perform_brute_force).grid(
            row=3, column=0, columnspan=2, pady=10)
        ttk.Button(self.tab_brute_force, text="清除", command=self.clear_brute_force_fields).grid(
            row=4, column=0, columnspan=2)

    def init_collision_tab(self):
        """初始化密钥碰撞分析标签页"""
        # 明文输入
        ttk.Label(self.tab_collision, text="测试明文 (8位二进制):").grid(row=0, column=0, padx=5, pady=5, sticky="w")
        self.collision_plaintext_entry = ttk.Entry(self.tab_collision, width=50)
        self.collision_plaintext_entry.grid(row=0, column=1, padx=5, pady=5)
        self.collision_plaintext_entry.insert(0, "00000000")

        # 结果显示
        ttk.Label(self.tab_collision, text="密钥碰撞结果:").grid(row=1, column=0, padx=5, pady=5, sticky="nw")
        self.collision_result_text = tk.Text(self.tab_collision, width=40, height=15)
        self.collision_result_text.grid(row=1, column=1, padx=5, pady=5)

        # 按钮
        ttk.Button(self.tab_collision, text="分析密钥碰撞", command=self.perform_collision_analysis).grid(
            row=2, column=0, columnspan=2, pady=10)
        ttk.Button(self.tab_collision, text="清除", command=self.clear_collision_fields).grid(
            row=3, column=0, columnspan=2)

    def validate_binary_input(self, input_str, length):
        """验证二进制输入是否有效"""
        if len(input_str) != length:
            return False, f"长度必须为{length}位"
        for c in input_str:
            if c not in ['0', '1']:
                return False, "只能包含0和1"
        return True, "输入有效"

    def perform_encrypt(self):
        """执行加密操作"""
        plaintext = self.plaintext_entry.get()
        key_str = self.key_entry.get()

        # 验证密钥
        valid, msg = self.validate_binary_input(key_str, 10)
        if not valid:
            messagebox.showerror("输入错误", f"密钥{msg}")
            return

        # 转换密钥为比特列表
        key = [int(c) for c in key_str]

        try:
            # 执行加密
            ciphertext = encrypt_string(plaintext, key)
            self.ciphertext_entry.delete(0, tk.END)
            self.ciphertext_entry.insert(0, ciphertext)
        except Exception as e:
            messagebox.showerror("加密错误", str(e))

    def perform_decrypt(self):
        """执行解密操作"""
        ciphertext = self.ciphertext_entry.get()
        key_str = self.key_entry.get()

        # 验证密钥
        valid, msg = self.validate_binary_input(key_str, 10)
        if not valid:
            messagebox.showerror("输入错误", f"密钥{msg}")
            return

        # 转换密钥为比特列表
        key = [int(c) for c in key_str]

        try:
            # 执行解密
            plaintext = decrypt_string(ciphertext, key)
            self.decrypt_entry.delete(0, tk.END)
            self.decrypt_entry.insert(0, plaintext)
        except Exception as e:
            messagebox.showerror("解密错误", str(e))

    def perform_brute_force(self):
        """执行暴力破解"""
        plaintext_str = self.bf_plaintext_entry.get()
        ciphertext_str = self.bf_ciphertext_entry.get()

        # 验证输入
        valid, msg = self.validate_binary_input(plaintext_str, 8)
        if not valid:
            messagebox.showerror("输入错误", f"明文{msg}")
            return

        valid, msg = self.validate_binary_input(ciphertext_str, 8)
        if not valid:
            messagebox.showerror("输入错误", f"密文{msg}")
            return

        # 转换为比特列表
        plaintext = [int(c) for c in plaintext_str]
        ciphertext = [int(c) for c in ciphertext_str]

        # 执行暴力破解
        self.bf_result_text.delete(1.0, tk.END)
        self.bf_result_text.insert(tk.END, "正在暴力破解，请稍候...\n")
        self.root.update()

        try:
            found_keys = brute_force_crack(plaintext, ciphertext)

            self.bf_result_text.delete(1.0, tk.END)
            if found_keys:
                self.bf_result_text.insert(tk.END, f"找到{len(found_keys)}个匹配的密钥:\n")
                for key in found_keys:
                    self.bf_result_text.insert(tk.END, ''.join(map(str, key)) + "\n")
            else:
                self.bf_result_text.insert(tk.END, "未找到匹配的密钥")
        except Exception as e:
            self.bf_result_text.delete(1.0, tk.END)
            self.bf_result_text.insert(tk.END, f"破解出错: {str(e)}")

    def perform_collision_analysis(self):
        """执行密钥碰撞分析"""
        plaintext_str = self.collision_plaintext_entry.get()

        # 验证输入
        valid, msg = self.validate_binary_input(plaintext_str, 8)
        if not valid:
            messagebox.showerror("输入错误", f"明文{msg}")
            return

        # 转换为比特列表
        plaintext = [int(c) for c in plaintext_str]

        # 执行分析
        self.collision_result_text.delete(1.0, tk.END)
        self.collision_result_text.insert(tk.END, "正在分析密钥碰撞，请稍候...\n")
        self.root.update()

        try:
            collision_results = analyze_key_collisions(plaintext)

            self.collision_result_text.delete(1.0, tk.END)
            self.collision_result_text.insert(tk.END, f"分析完成，共发现{len(collision_results)}组密钥碰撞:\n\n")

            for i, (ciphertext, keys) in enumerate(collision_results.items(), 1):
                ciphertext_str = ''.join(map(str, ciphertext))
                self.collision_result_text.insert(tk.END, f"第{i}组: 密文 {ciphertext_str}\n")
                self.collision_result_text.insert(tk.END, f"  包含{len(keys)}个密钥:\n")
                for key in keys:
                    self.collision_result_text.insert(tk.END, f"  {''.join(map(str, key))}\n")
                self.collision_result_text.insert(tk.END, "\n")
        except Exception as e:
            self.collision_result_text.delete(1.0, tk.END)
            self.collision_result_text.insert(tk.END, f"分析出错: {str(e)}")

    def clear_encrypt_fields(self):
        """清除加密解密标签页的输入"""
        self.plaintext_entry.delete(0, tk.END)
        self.key_entry.delete(0, tk.END)
        self.ciphertext_entry.delete(0, tk.END)
        self.decrypt_entry.delete(0, tk.END)

    def clear_brute_force_fields(self):
        """清除暴力破解标签页的输入"""
        self.bf_plaintext_entry.delete(0, tk.END)
        self.bf_ciphertext_entry.delete(0, tk.END)
        self.bf_result_text.delete(1.0, tk.END)

    def clear_collision_fields(self):
        """清除密钥碰撞分析标签页的输入"""
        self.collision_plaintext_entry.delete(0, tk.END)
        self.collision_result_text.delete(1.0, tk.END)


if __name__ == "__main__":
    # 创建并运行GUI
    root = tk.Tk()
    app = SDesGUI(root)
    root.mainloop()
