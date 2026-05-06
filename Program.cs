using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.RegularExpressions;
using Serilog;

namespace UserRegistrationValidator
{
    class Program
    {
        // Предустановленный список логинов, с которыми нельзя совпадать
        private static readonly HashSet<string> ForbiddenLogins = new HashSet<string>
        {
            "admin",
            "root",
            "user",
            "test",
            "moderator",
            "support"
        };

        // Хранилище для маскирования паролей (кэш)
        private static readonly Dictionary<string, string> PasswordMaskCache = new Dictionary<string, string>();

        static void Main(string[] args)
        {
            // Настройка Serilog
            string template = "{Timestamp:HH:mm:ss} | [{Level:u3}] | {Message:lj}{NewLine}{Exception}";
            Log.Logger = new LoggerConfiguration()
                .MinimumLevel.Debug()
                .WriteTo.Console(outputTemplate: template)
                .WriteTo.File("logs/registration_log_.txt",
                    outputTemplate: template,
                    rollingInterval: RollingInterval.Day,
                    encoding: System.Text.Encoding.UTF8)
                .CreateLogger();

            Log.Information("Приложение для проверки регистрации пользователей запущено");

            Console.WriteLine("============================================");
            Console.WriteLine("   РЕГИСТРАЦИЯ НОВОГО ПОЛЬЗОВАТЕЛЯ");
            Console.WriteLine("============================================");
            Console.WriteLine();
            Console.WriteLine("Требования к ЛОГИНУ:");
            Console.WriteLine("  • Телефон: +X-XXX-XXX-XXXX (пример: +7-123-456-7890)");
            Console.WriteLine("  • Email: xxx@xxx.xxx (пример: user@example.com)");
            Console.WriteLine("  • Строка: ТОЛЬКО ЛАТИНИЦА (a-z, A-Z), цифры (0-9), знак подчеркивания (_)");
            Console.WriteLine("  • Строковый логин: минимум 5 символов");
            Console.WriteLine("  • Логин не должен быть: admin, root, user, test, moderator, support");
            Console.WriteLine();
            Console.WriteLine("Требования к ПАРОЛЮ:");
            Console.WriteLine("  • Минимум 7 символов");
            Console.WriteLine("  • ТОЛЬКО КИРИЛЛИЦА (А-Я, а-я), цифры и спецсимволы");
            Console.WriteLine("  • Обязательно: заглавная буква + строчная буква + цифра + спецсимвол");
            Console.WriteLine("  • ЛАТИНИЦА (английские буквы) в пароле ЗАПРЕЩЕНА!");
            Console.WriteLine("  • Пример: Пароль123!");
            Console.WriteLine();
            Console.WriteLine("============================================");
            Console.WriteLine();

            // Интерактивный режим
            while (true)
            {
                Console.WriteLine("\n--- Новая попытка регистрации ---");
                Console.Write("Введите логин (или 'exit' для выхода): ");
                string login = Console.ReadLine();
                if (login?.ToLower() == "exit")
                {
                    Console.WriteLine("До свидания!");
                    break;
                }

                Console.Write("Введите пароль (только КИРИЛЛИЦА!): ");
                string password = ReadPassword();

                Console.Write("Подтверждение пароля: ");
                string confirmPassword = ReadPassword();

                var (isSuccess, message) = ValidateRegistration(login, password, confirmPassword);

                Console.WriteLine($"\n{'=',55}");
                Console.WriteLine($"Результат: {(isSuccess ? "True ✓" : "False ✗")}");
                if (!string.IsNullOrEmpty(message))
                {
                    Console.ForegroundColor = isSuccess ? ConsoleColor.Green : ConsoleColor.Red;
                    Console.WriteLine($"Сообщение: {message}");
                    Console.ResetColor();
                }
                else
                {
                    Console.ForegroundColor = ConsoleColor.Green;
                    Console.WriteLine("Регистрация прошла успешно!");
                    Console.ResetColor();
                }
                Console.WriteLine($"{'=',55}");

                Console.WriteLine("\nНажмите Enter для новой регистрации...");
                Console.ReadLine();
            }

            Log.Information("Приложение завершено");
            Log.CloseAndFlush();
        }

        
        static string ReadPassword()
        {
            string password = "";
            ConsoleKeyInfo key;
            do
            {
                key = Console.ReadKey(true);
                if (key.Key != ConsoleKey.Backspace && key.Key != ConsoleKey.Enter && !char.IsControl(key.KeyChar))
                {
                    password += key.KeyChar;
                    Console.Write("*");
                }
                else if (key.Key == ConsoleKey.Backspace && password.Length > 0)
                {
                    password = password.Substring(0, password.Length - 1);
                    Console.Write("\b \b");
                }
            } while (key.Key != ConsoleKey.Enter);
            Console.WriteLine();
            return password;
        }

       
        static string MaskPassword(string password)
        {
            if (string.IsNullOrEmpty(password))
                return "***";

            lock (PasswordMaskCache)
            {
                if (PasswordMaskCache.ContainsKey(password))
                    return PasswordMaskCache[password];

                string mask;
                if (password.Length <= 4)
                {
                    mask = new string('*', password.Length);
                }
                else
                {
                    mask = password.Substring(0, 2) + new string('*', password.Length - 3) + password[password.Length - 1];
                }

                PasswordMaskCache[password] = mask;
                return mask;
            }
        }

        
        public static (bool isSuccess, string message) ValidateRegistration(string login, string password, string confirmPassword)
        {
            string maskedPassword = MaskPassword(password);
            string maskedConfirm = MaskPassword(confirmPassword);

            try
            {
                // 1. Проверка на пустые значения
                if (string.IsNullOrWhiteSpace(login))
                {
                    Log.Warning("Ошибка: пустой логин | Пароль: {MaskedPwd}", maskedPassword);
                    return (false, "Логин не может быть пустым");
                }

                if (string.IsNullOrWhiteSpace(password))
                {
                    Log.Warning("Ошибка: пустой пароль | Логин: {Login}", login);
                    return (false, "Пароль не может быть пустым");
                }

                // 2. Проверка формата логина
                bool isPhone = IsPhoneFormat(login);
                bool isEmail = IsEmailFormat(login);
                bool isStringFormat = IsStringFormat(login);

                if (!isPhone && !isEmail && !isStringFormat)
                {
                    string error = "Логин не соответствует ни одному из допустимых форматов.\n" +
                                   "• Телефон: +X-XXX-XXX-XXXX (пример: +7-123-456-7890)\n" +
                                   "• Email: xxx@xxx.xxx (пример: user@example.com)\n" +
                                   "• Строка: ТОЛЬКО ЛАТИНИЦА (a-z, A-Z), цифры (0-9), знак подчеркивания (_), минимум 5 символов";
                    Log.Warning("Ошибка: неверный формат логина | Логин: {Login}", login);
                    return (false, error);
                }

                // 3. Проверка длины строкового логина
                if (isStringFormat && login.Length < 5)
                {
                    string error = $"Логин в виде строки должен содержать минимум 5 символов (сейчас {login.Length})";
                    Log.Warning("Ошибка: короткий строковый логин | Логин: {Login}", login);
                    return (false, error);
                }

                // 4. Проверка на запрещенные логины
                if (ForbiddenLogins.Contains(login.ToLower()))
                {
                    string error = $"Логин '{login}' занят. Доступные логины: любые, кроме: {string.Join(", ", ForbiddenLogins)}";
                    Log.Warning("Ошибка: запрещенный логин | Логин: {Login}", login);
                    return (false, error);
                }

                // 5. Проверка длины пароля
                if (password.Length < 7)
                {
                    string error = $"Пароль должен содержать минимум 7 символов (сейчас {password.Length})";
                    Log.Warning("Ошибка: короткий пароль | Логин: {Login}", login);
                    return (false, error);
                }

                // 6. Проверка пароля (только КИРИЛЛИЦА, цифры, спецсимволы)
                if (!IsValidPasswordChars(password))
                {
                    string error = "Пароль может содержать ТОЛЬКО КИРИЛЛИЦУ (русские буквы А-Я, а-я), цифры и спецсимволы.\n" +
                                   "ЛАТИНИЦА (английские буквы) и пробелы ЗАПРЕЩЕНЫ!\n" +
                                   "Пример правильного пароля: Пароль123!";
                    Log.Warning("Ошибка: недопустимые символы в пароле | Логин: {Login}", login);
                    return (false, error);
                }

                // 7. Проверка наличия заглавной буквы (кириллица)
                if (!password.Any(c => char.IsUpper(c) && c >= 'А' && c <= 'Я'))
                {
                    string error = "Пароль должен содержать минимум одну заглавную букву кириллицы (А-Я)";
                    Log.Warning("Ошибка: нет заглавной буквы | Логин: {Login}", login);
                    return (false, error);
                }

                // 8. Проверка наличия строчной буквы (кириллица)
                if (!password.Any(c => char.IsLower(c) && c >= 'а' && c <= 'я'))
                {
                    string error = "Пароль должен содержать минимум одну строчную букву кириллицы (а-я)";
                    Log.Warning("Ошибка: нет строчной буквы | Логин: {Login}", login);
                    return (false, error);
                }

                // 9. Проверка наличия цифры
                if (!password.Any(char.IsDigit))
                {
                    string error = "Пароль должен содержать минимум одну цифру";
                    Log.Warning("Ошибка: нет цифры | Логин: {Login}", login);
                    return (false, error);
                }

                // 10. Проверка наличия спецсимвола
                if (!HasSpecialCharacter(password))
                {
                    string error = "Пароль должен содержать минимум один спецсимвол: ! @ # $ % ^ & * ( ) _ + - = [ ] { } ; : ' \" , . < > / ? \\ | ` ~";
                    Log.Warning("Ошибка: нет спецсимвола | Логин: {Login}", login);
                    return (false, error);
                }

                // 11. Проверка совпадения паролей
                if (password != confirmPassword)
                {
                    string error = "Пароль и подтверждение пароля не совпадают";
                    Log.Warning("Ошибка: пароли не совпадают | Логин: {Login}", login);
                    return (false, error);
                }

                // Успешная регистрация
                Log.Information("УСПЕШНАЯ РЕГИСТРАЦИЯ | Логин: {Login} | Пароль: {MaskedPwd}", login, maskedPassword);
                return (true, "");
            }
            catch (Exception ex)
            {
                Log.Error(ex, "Критическая ошибка | Логин: {Login}", login ?? "null");
                return (false, $"Внутренняя ошибка: {ex.Message}");
            }
        }

       
        static bool IsPhoneFormat(string login)
        {
            if (string.IsNullOrEmpty(login)) return false;
            Regex phoneRegex = new Regex(@"^\+\d-\d{3}-\d{3}-\d{4}$");
            return phoneRegex.IsMatch(login);
        }

       
        static bool IsEmailFormat(string login)
        {
            if (string.IsNullOrEmpty(login)) return false;
            Regex emailRegex = new Regex(@"^[^@\s]+@[^@\s]+\.[^@\s]+$");
            return emailRegex.IsMatch(login);
        }

        static bool IsStringFormat(string login)
        {
            if (string.IsNullOrEmpty(login)) return false;
            Regex stringRegex = new Regex(@"^[a-zA-Z0-9_]+$");
            return stringRegex.IsMatch(login);
        }

        
        static bool IsValidPasswordChars(string password)
        {
            if (string.IsNullOrEmpty(password)) return false;
            Regex validCharsRegex = new Regex(@"^[а-яА-ЯёЁ0-9!@#$%^&*()_+\-=\[\]{};:'"",.<>/?\\|`~]+$");
            return validCharsRegex.IsMatch(password);
        }

        static bool HasSpecialCharacter(string password)
        {
            if (string.IsNullOrEmpty(password)) return false;
            Regex specialCharRegex = new Regex(@"[!@#$%^&*()_+\-=\[\]{};:'"",.<>/?\\|`~]");
            return specialCharRegex.IsMatch(password);
        }
    }
}