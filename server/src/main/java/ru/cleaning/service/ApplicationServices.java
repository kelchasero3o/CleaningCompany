package ru.cleaning.service;

import ru.cleaning.config.AppConfig;
import ru.cleaning.db.Database;
import ru.cleaning.repository.AuditRepository;
import ru.cleaning.repository.ClientRepository;
import ru.cleaning.repository.InventoryRepository;
import ru.cleaning.repository.OrderRepository;
import ru.cleaning.repository.RoleRequestRepository;
import ru.cleaning.repository.SessionRepository;
import ru.cleaning.repository.StatisticsRepository;
import ru.cleaning.repository.UserRepository;

public final class ApplicationServices {
    private final AppConfig config;
    private final AuditService audit;
    private final AuthService auth;
    private final RoleRequestService roleRequests;
    private final ClientService clients;
    private final OrderService orders;
    private final InventoryService inventory;
    private final UserService users;
    private final ReportService reports;

    public ApplicationServices(Database database, AppConfig config) {
        this.config = config;
        UserRepository userRepository = new UserRepository(database);
        SessionRepository sessionRepository = new SessionRepository(database);
        RoleRequestRepository roleRequestRepository = new RoleRequestRepository(database);
        ClientRepository clientRepository = new ClientRepository(database);
        OrderRepository orderRepository = new OrderRepository(database);
        InventoryRepository inventoryRepository = new InventoryRepository(database);
        AuditRepository auditRepository = new AuditRepository(database);
        StatisticsRepository statisticsRepository = new StatisticsRepository(database);

        this.audit = new AuditService(database, auditRepository);
        this.auth = new AuthService(database, config, userRepository, sessionRepository, roleRequestRepository, audit);
        this.roleRequests = new RoleRequestService(database, roleRequestRepository, userRepository,
                sessionRepository, audit);
        this.clients = new ClientService(database, clientRepository, audit);
        this.orders = new OrderService(database, orderRepository, clientRepository, inventoryRepository,
                audit, config);
        this.inventory = new InventoryService(database, inventoryRepository, audit, config);
        this.users = new UserService(database, userRepository, sessionRepository, roleRequestRepository, audit);
        this.reports = new ReportService(database, statisticsRepository, auditRepository);
    }

    public AppConfig config() { return config; }
    public AuditService audit() { return audit; }
    public AuthService auth() { return auth; }
    public RoleRequestService roleRequests() { return roleRequests; }
    public ClientService clients() { return clients; }
    public OrderService orders() { return orders; }
    public InventoryService inventory() { return inventory; }
    public UserService users() { return users; }
    public ReportService reports() { return reports; }
}
