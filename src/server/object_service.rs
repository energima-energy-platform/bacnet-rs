use std::{net::SocketAddr, sync::Arc};

use crate::{
    object::{
        database::ObjectDatabase, intrinsic::NotifyType, EventState, ObjectError, ObjectIdentifier,
        ObjectType, PropertyIdentifier, PropertyValue, Segmentation,
    },
    property::{
        datatype::Element, BacnetAddress, CovSubscriptionValue, ObjectPropertyReference, Recipient,
        RecipientProcess, TimestampValue,
    },
    service::{
        event_information::{
            AlarmSummary, EventSummary, GetAlarmSummaryAck, GetEventInformationAck,
            GetEventInformationRequest,
        },
        list_element::ListElementRequest,
        ConfirmedServiceChoice, IAmRequest, PropertyReference, PropertyResult, ReadAccessResult,
        ReadPropertyMultipleRequest, ReadPropertyMultipleResponse, ReadPropertyRequest,
        ReadPropertyResponse, SubscribeCovPropertyRequest, SubscribeCovRequest,
        WritePropertyMultipleRequest, WritePropertyRequest,
    },
};

/// Executes BACnet object services against a hosted object database.
#[derive(Clone)]
pub struct ObjectService {
    database: Arc<ObjectDatabase>,
    addresses: super::AddressCache,
    subscriptions: crate::cov::CovSubscriptions,
    transactions: super::Transactions,
    acknowledgements: Arc<std::sync::Mutex<Vec<crate::event::Acknowledgement>>>,
    read_only: Arc<std::sync::RwLock<Vec<PropertyIdentifier>>>,
}

/// Decode the value carried by a WriteProperty request.
///
/// Application tags alone cannot describe BACnet's constructed datatypes: a
/// `BACnetDestination` is a context-tagged sequence, and `Recipient_List` is a
/// list of them. The property's datatype is what tells a device how to read
/// those, and whether a run of values is an array, a list, or one value.
fn decode_written_value(
    property: PropertyIdentifier,
    encoded: &[u8],
) -> Result<PropertyValue, ObjectError> {
    match crate::property::datatype::datatype(property) {
        // An empty payload clears a list or array, which is how a recipient
        // deregisters.
        Some(datatype) => crate::service::decode_values_for(property, encoded)
            .ok()
            .and_then(|values| datatype.collect(values))
            .ok_or(ObjectError::InvalidPropertyType),
        None => decode_one(Element::Any, encoded),
    }
}

/// Decode a value that must fill `encoded` exactly.
fn decode_one(element: Element, encoded: &[u8]) -> Result<PropertyValue, ObjectError> {
    let (value, consumed) = element
        .decode(encoded)
        .map_err(|_| ObjectError::InvalidPropertyType)?;
    if consumed != encoded.len() {
        return Err(ObjectError::InvalidPropertyType);
    }
    Ok(value)
}

impl ObjectService {
    pub fn new(database: Arc<ObjectDatabase>) -> Self {
        Self {
            transactions: super::Transactions::new(Arc::clone(&database)),
            database,
            addresses: super::AddressCache::new(),
            subscriptions: crate::cov::CovSubscriptions::new(),
            acknowledgements: Arc::default(),
            read_only: Arc::default(),
        }
    }

    /// Refuse clients' writes to these properties, on every object, with
    /// WRITE_ACCESS_DENIED. The device itself can still set them.
    pub fn set_read_only(&self, properties: Vec<PropertyIdentifier>) {
        *self.read_only.write().unwrap() = properties;
    }

    fn check_writable(&self, property: PropertyIdentifier) -> Result<(), ObjectError> {
        match self.read_only.read().unwrap().contains(&property) {
            true => Err(ObjectError::WriteAccessDenied),
            false => Ok(()),
        }
    }

    /// Acknowledge an alarm, as 135-2020 13.5.1.3 has it.
    ///
    /// The time stamp must be the one recorded for the transition into the
    /// acknowledged state; anything else, including an object with no
    /// transitions to match, is INVALID_TIME_STAMP. A transition awaiting
    /// acknowledgement is queued for
    /// [`take_acknowledgements`](Self::take_acknowledgements), since telling
    /// the recipients needs a clock and a socket this does not have; one that
    /// is not succeeds and is told to nobody, so a repeated acknowledgement
    /// cannot notify twice.
    pub fn acknowledge_alarm(
        &self,
        request: &crate::service::acknowledge_alarm::AcknowledgeAlarmRequest,
    ) -> Result<(), ObjectError> {
        let transition =
            crate::object::intrinsic::EventTransition::for_state(request.event_state_acknowledged);
        let awaited = self
            .database
            .with_object_mut(request.event_object_identifier, |object| {
                let reporting = object
                    .intrinsic_mut()
                    .ok_or(ObjectError::InvalidTimeStamp)?;
                if reporting.event_time_stamps[transition.bit_index()] != request.time_stamp {
                    return Err(ObjectError::InvalidTimeStamp);
                }
                let awaited = !reporting.acked_transitions.contains(transition);
                reporting.acked_transitions.set(transition, true);
                Ok(awaited)
            })
            .ok_or(ObjectError::NotFound)??;
        if !awaited {
            return Ok(());
        }
        self.acknowledgements
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(crate::event::Acknowledgement {
                object: request.event_object_identifier,
                state: request.event_state_acknowledged,
            });
        Ok(())
    }

    /// Acknowledgements received since the last call, for
    /// [`EventEngine::acknowledged`](crate::event::EventEngine::acknowledged)
    /// to turn into ACK_NOTIFICATIONs.
    pub fn take_acknowledgements(&self) -> Vec<crate::event::Acknowledgement> {
        std::mem::take(
            &mut *self
                .acknowledgements
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        )
    }

    /// The confirmed requests this device has sent and not yet had answered.
    /// Give it to the device's [`Notifier`](super::Notifier) with
    /// [`with_transactions`](super::Notifier::with_transactions).
    pub fn transactions(&self) -> &super::Transactions {
        &self.transactions
    }

    /// The device's COV subscription table.
    pub fn subscriptions(&self) -> &crate::cov::CovSubscriptions {
        &self.subscriptions
    }

    /// Register, renew or cancel a COV subscription.
    ///
    /// A request carrying neither a confirmation preference nor a lifetime is a
    /// cancellation. Cancelling something that was never subscribed still
    /// succeeds: the subscriber's intent - not being subscribed - is satisfied.
    pub fn subscribe_cov(
        &self,
        request: &SubscribeCovRequest,
        source: Option<SocketAddr>,
    ) -> Result<(), ObjectError> {
        let Some(address) = source else {
            // Without a source there is nowhere to send notifications.
            return Err(ObjectError::InvalidConfiguration(
                "COV subscription has no source address".to_string(),
            ));
        };

        // Refuse to watch an object that is not here, so a subscriber finds out
        // now rather than never hearing anything.
        if self
            .database
            .get_property(
                request.monitored_object_identifier,
                PropertyIdentifier::PresentValue,
            )
            .is_err()
        {
            return Err(ObjectError::NotFound);
        }

        let key = crate::cov::SubscriptionKey {
            process_identifier: request.subscriber_process_identifier,
            monitored_object: request.monitored_object_identifier,
            monitored_property: None,
            address,
        };

        if request.is_cancellation() {
            self.subscriptions.cancel(&key);
            return Ok(());
        }

        self.subscriptions
            .subscribe(crate::cov::Subscription {
                key,
                confirmed: request.issue_confirmed_notifications.unwrap_or(false),
                expires_at: self.subscriptions.expiry_for(request.lifetime),
                cov_increment: None,
            })
            .map_err(|_| ObjectError::NoSpaceToAddListElement)
    }

    /// Register, renew or cancel a subscription to one named property.
    ///
    /// Differs from [`Self::subscribe_cov`] in what it watches rather than in how
    /// it is maintained: the named property is part of the subscription's
    /// identity, so a subscriber may hold several against one object, and a
    /// cancellation removes only the property it names.
    pub fn subscribe_cov_property(
        &self,
        request: &SubscribeCovPropertyRequest,
        source: Option<SocketAddr>,
    ) -> Result<(), ObjectError> {
        let Some(address) = source else {
            return Err(ObjectError::InvalidConfiguration(
                "COV subscription has no source address".to_string(),
            ));
        };

        // Watching one element of an array would mean tracking the element
        // rather than the property, which the engine does not do. Saying so is
        // better than subscribing to the whole property and reporting changes
        // the subscriber did not ask about.
        if request.monitored_property.property_array_index.is_some() {
            return Err(ObjectError::OptionalFunctionalityNotSupported);
        }

        let property = request.monitored_property.property_identifier;
        // Reading it now is what distinguishes an unknown object from an unknown
        // property, so the subscriber is told which of the two it got wrong.
        self.database
            .get_property(request.monitored_object_identifier, property)?;

        let key = crate::cov::SubscriptionKey {
            process_identifier: request.subscriber_process_identifier,
            monitored_object: request.monitored_object_identifier,
            monitored_property: Some(property),
            address,
        };

        if request.is_cancellation() {
            self.subscriptions.cancel(&key);
            return Ok(());
        }

        self.subscriptions
            .subscribe(crate::cov::Subscription {
                key,
                confirmed: request.issue_confirmed_notifications.unwrap_or(false),
                expires_at: self.subscriptions.expiry_for(request.lifetime),
                cov_increment: request.cov_increment,
            })
            .map_err(|_| ObjectError::NoSpaceToAddListElement)
    }

    /// Device-to-address bindings this service has learned from requests.
    pub fn addresses(&self) -> &super::AddressCache {
        &self.addresses
    }

    pub fn database(&self) -> &Arc<ObjectDatabase> {
        &self.database
    }

    pub fn supports_confirmed_service(&self, service: ConfirmedServiceChoice) -> bool {
        let Some(bit) = services_supported_bit(service) else {
            return false;
        };
        let device = self.database.get_device_id();

        matches!(
            self.database
                .get_property(device, PropertyIdentifier::ProtocolServicesSupported),
            Ok(PropertyValue::BitString(bits))
                if bits.get(bit).copied().unwrap_or(false)
        )
    }

    pub fn read_property(
        &self,
        request: &ReadPropertyRequest,
    ) -> Result<ReadPropertyResponse, ObjectError> {
        let property_values = self.read_property_values(
            request.object_identifier,
            request.property_identifier,
            request.property_array_index,
        )?;
        let mut response = ReadPropertyResponse::new(
            request.object_identifier,
            request.property_identifier,
            property_values,
        );
        response.property_array_index = request.property_array_index;
        Ok(response)
    }

    pub fn read_property_multiple(
        &self,
        request: &ReadPropertyMultipleRequest,
    ) -> ReadPropertyMultipleResponse {
        let read_access_results = request
            .read_access_specifications
            .iter()
            .map(|specification| {
                let references = self.expand_property_references(
                    specification.object_identifier,
                    &specification.property_references,
                );
                let results = match references {
                    Ok(references) => references
                        .into_iter()
                        .map(|reference| {
                            match self.read_property_values(
                                specification.object_identifier,
                                reference.property_identifier,
                                reference.property_array_index,
                            ) {
                                Ok(values) => PropertyResult::value(
                                    reference.property_identifier,
                                    reference.property_array_index,
                                    values,
                                ),
                                Err(error) => {
                                    let (error_class, error_code) = object_error_codes(&error);
                                    PropertyResult::error(
                                        reference.property_identifier,
                                        reference.property_array_index,
                                        error_class,
                                        error_code,
                                    )
                                }
                            }
                        })
                        .collect(),
                    Err(error) => {
                        let (error_class, error_code) = object_error_codes(&error);
                        specification
                            .property_references
                            .iter()
                            .map(|reference| {
                                PropertyResult::error(
                                    reference.property_identifier,
                                    reference.property_array_index,
                                    error_class,
                                    error_code,
                                )
                            })
                            .collect()
                    }
                };

                ReadAccessResult::new(specification.object_identifier, results)
            })
            .collect();

        ReadPropertyMultipleResponse::new(read_access_results)
    }

    fn read_property_values(
        &self,
        object_identifier: ObjectIdentifier,
        property_identifier: PropertyIdentifier,
        property_array_index: Option<u32>,
    ) -> Result<Vec<PropertyValue>, ObjectError> {
        let is_device = object_identifier == self.database.get_device_id();
        let value = match property_identifier {
            PropertyIdentifier::ObjectList if is_device => PropertyValue::Array(
                self.database
                    .get_all_objects()
                    .into_iter()
                    .map(PropertyValue::ObjectIdentifier)
                    .collect(),
            ),
            PropertyIdentifier::ActiveCovSubscriptions if is_device => {
                PropertyValue::List(self.active_cov_subscriptions())
            }
            PropertyIdentifier::PropertyList => {
                let mut properties = self.properties_for(object_identifier)?;
                properties.retain(|property| {
                    !matches!(
                        property,
                        PropertyIdentifier::ObjectIdentifier
                            | PropertyIdentifier::ObjectName
                            | PropertyIdentifier::ObjectType
                            | PropertyIdentifier::PropertyList
                    )
                });
                PropertyValue::Array(
                    properties
                        .into_iter()
                        .map(|property| PropertyValue::Enumerated(property.into()))
                        .collect(),
                )
            }
            _ => self
                .database
                .get_property(object_identifier, property_identifier)?,
        };

        select_array_value(value, property_array_index)
    }

    /// The Device object's Active_COV_Subscriptions, built from the live table.
    ///
    /// The property belongs to the Device object, but the subscriptions belong to
    /// the service that maintains them, and `Device::get_property` has no way to
    /// reach them — so it is answered from the same seam Object_List already uses.
    ///
    /// A subscriber whose address is not a BACnet/IP one is left out rather than
    /// described with an address that would not reach it. Annex J is four octets
    /// and a port; an IPv6 peer has no MAC this field can carry.
    fn active_cov_subscriptions(&self) -> Vec<PropertyValue> {
        let now = self.subscriptions.now();
        let mut live = self.subscriptions.all();

        // The table is a HashMap, which hands them back in whatever order it
        // likes. A client reading the list twice should not see it shuffle.
        live.sort_by_key(|subscription| {
            (
                subscription.key.process_identifier,
                u32::from(subscription.key.monitored_object.object_type),
                subscription.key.monitored_object.instance,
                subscription
                    .key
                    .monitored_property
                    .map_or(0, |property| u32::from(property) + 1),
            )
        });

        live.into_iter()
            .filter_map(|subscription| {
                let mac = super::address_cache::mac_from_socket_address(subscription.key.address)?;
                Some(PropertyValue::CovSubscription(CovSubscriptionValue {
                    recipient: RecipientProcess {
                        recipient: Recipient::Address(BacnetAddress {
                            // Zero is the local network, which is where a
                            // subscriber that reached this socket directly is.
                            network: 0,
                            mac_address: mac,
                        }),
                        process_identifier: subscription.key.process_identifier,
                    },
                    monitored_property: ObjectPropertyReference {
                        object_identifier: subscription.key.monitored_object,
                        // A plain SubscribeCOV names no property — it asks for
                        // the standard set — but this field is not optional, and
                        // Present_Value is the member of that set a subscriber
                        // actually subscribed for.
                        property_identifier: subscription
                            .key
                            .monitored_property
                            .unwrap_or(PropertyIdentifier::PresentValue),
                        array_index: None,
                    },
                    issue_confirmed_notifications: subscription.confirmed,
                    time_remaining: subscription.time_remaining(now),
                    cov_increment: subscription.cov_increment,
                }))
            })
            .collect()
    }

    fn properties_for(
        &self,
        object_identifier: ObjectIdentifier,
    ) -> Result<Vec<PropertyIdentifier>, ObjectError> {
        let mut properties = self.database.property_list(object_identifier)?;
        if object_identifier == self.database.get_device_id()
            && !properties.contains(&PropertyIdentifier::ObjectList)
        {
            properties.push(PropertyIdentifier::ObjectList);
        }
        if object_identifier == self.database.get_device_id()
            && !properties.contains(&PropertyIdentifier::ActiveCovSubscriptions)
        {
            properties.push(PropertyIdentifier::ActiveCovSubscriptions);
        }
        if !properties.contains(&PropertyIdentifier::PropertyList) {
            properties.push(PropertyIdentifier::PropertyList);
        }
        Ok(properties)
    }

    fn expand_property_references(
        &self,
        object_identifier: ObjectIdentifier,
        references: &[PropertyReference],
    ) -> Result<Vec<PropertyReference>, ObjectError> {
        let mut expanded = Vec::new();
        for reference in references {
            if reference.property_identifier == PropertyIdentifier::All {
                let array_index = reference.property_array_index;
                expanded.extend(self.properties_for(object_identifier)?.into_iter().map(
                    |property| {
                        let mut reference = PropertyReference::new(property);
                        reference.property_array_index = array_index;
                        reference
                    },
                ));
            } else {
                expanded.push(reference.clone());
            }
        }
        Ok(expanded)
    }

    pub fn write_property(
        &self,
        request: &WritePropertyRequest,
        source: Option<SocketAddr>,
    ) -> Result<(), ObjectError> {
        let property: PropertyIdentifier = request.property_identifier.into();
        self.check_writable(property)?;
        let value = match request.property_array_index {
            Some(index) => self.write_element(request, property, index)?,
            None => decode_written_value(property, &request.property_value)?,
        };

        if property == PropertyIdentifier::RecipientList {
            if let PropertyValue::List(entries) = &value {
                self.learn_recipients(entries, source);
            }
        }

        self.database.set_property_with_priority(
            request.object_identifier,
            property,
            value,
            request.priority,
        )
    }

    /// GetEventInformation: objects outside normal or awaiting acknowledgement,
    /// in identifier order, a page at a time.
    ///
    /// A page is as many summaries as fit `max_apdu`, the most the requester
    /// takes in one APDU, so it never needs segmenting. Summaries are built
    /// only until one does not fit, which is how the page knows more follow.
    pub fn get_event_information(
        &self,
        request: &GetEventInformationRequest,
        max_apdu: usize,
    ) -> GetEventInformationAck {
        let mut objects = self.database.get_all_objects();
        objects.sort_unstable_by_key(|&object| object_order(object));
        let after = request.last_received_object_identifier.map(object_order);
        let start = after.map_or(0, |after| {
            objects.partition_point(|&object| object_order(object) <= after)
        });
        let summaries = objects[start..]
            .iter()
            .filter_map(|&object| self.event_summary(object));

        let mut room = max_apdu.saturating_sub(PAGE_OVERHEAD);
        let mut page = Vec::new();
        let mut more_events = false;
        for summary in summaries {
            let length = summary.encoded_len();
            // The first goes in whatever its size: a page of none would have
            // the requester ask for the same page forever.
            if length > room && !page.is_empty() {
                more_events = true;
                break;
            }
            room = room.saturating_sub(length);
            page.push(summary);
        }
        GetEventInformationAck {
            list_of_event_summaries: page,
            more_events,
        }
    }

    /// GetAlarmSummary: objects in an alarm state whose notifications are
    /// alarms, as the standard defines it.
    pub fn get_alarm_summary(&self) -> GetAlarmSummaryAck {
        GetAlarmSummaryAck {
            alarms: self
                .event_summaries()
                .into_iter()
                .filter(|summary| {
                    summary.event_state != EventState::Normal
                        && summary.notify_type == NotifyType::Alarm
                })
                .map(|summary| AlarmSummary {
                    object_identifier: summary.object_identifier,
                    alarm_state: summary.event_state,
                    acknowledged_transitions: summary.acknowledged_transitions,
                })
                .collect(),
        }
    }

    fn event_summaries(&self) -> Vec<EventSummary> {
        let mut objects = self.database.get_all_objects();
        objects.sort_by_key(|&object| object_order(object));
        objects
            .into_iter()
            .filter_map(|object| self.event_summary(object))
            .collect()
    }

    fn event_summary(&self, object: ObjectIdentifier) -> Option<EventSummary> {
        let get = |property| self.database.get_property(object, property).ok();
        let event_state = match get(PropertyIdentifier::EventState)? {
            PropertyValue::Enumerated(state) => EventState::from(u16::try_from(state).ok()?),
            _ => return None,
        };
        let bits = |property| match get(property) {
            Some(PropertyValue::BitString(bits)) => {
                let bit = |index: usize| bits.get(index).copied().unwrap_or(true);
                [bit(0), bit(1), bit(2)]
            }
            _ => [true; 3],
        };
        let acknowledged_transitions = bits(PropertyIdentifier::AckedTransitions);
        if event_state == EventState::Normal && acknowledged_transitions == [true; 3] {
            return None;
        }

        let unspecified = TimestampValue::Time(255, 255, 255, 255);
        let mut event_time_stamps = [unspecified.clone(), unspecified.clone(), unspecified];
        if let Some(PropertyValue::Array(stamps)) = get(PropertyIdentifier::EventTimeStamps) {
            for (slot, stamp) in event_time_stamps.iter_mut().zip(stamps) {
                if let PropertyValue::Timestamp(stamp) = stamp {
                    *slot = stamp;
                }
            }
        }
        let notify_type = match get(PropertyIdentifier::NotifyType) {
            Some(PropertyValue::Enumerated(value)) => {
                NotifyType::try_from(value).unwrap_or(NotifyType::Alarm)
            }
            _ => NotifyType::Alarm,
        };

        let mut event_priorities = [crate::object::notification_class::DEFAULT_PRIORITY; 3];
        if let Some(PropertyValue::Unsigned(class)) = get(PropertyIdentifier::NotificationClass) {
            let class = ObjectIdentifier::new(ObjectType::NotificationClass, class as u32);
            if let Ok(PropertyValue::Array(priorities)) = self
                .database
                .get_property(class, PropertyIdentifier::Priority)
            {
                for (slot, priority) in event_priorities.iter_mut().zip(priorities) {
                    if let PropertyValue::Unsigned(priority) = priority {
                        *slot = priority as u32;
                    }
                }
            }
        }

        Some(EventSummary {
            object_identifier: object,
            event_state,
            acknowledged_transitions,
            event_time_stamps,
            notify_type,
            event_enable: bits(PropertyIdentifier::EventEnable),
            event_priorities,
        })
    }

    /// AddListElement: elements already in the list are not added again, and
    /// if any cannot be added none are.
    pub fn add_list_element(
        &self,
        request: &ListElementRequest,
        source: Option<SocketAddr>,
    ) -> Result<(), ObjectError> {
        self.change_list(request, |list| {
            for element in &request.list_of_elements {
                if !list.contains(element) {
                    list.push(element.clone());
                }
            }
            Ok(())
        })?;
        if request.property_identifier == PropertyIdentifier::RecipientList {
            self.learn_recipients(&request.list_of_elements, source);
        }
        Ok(())
    }

    /// RemoveListElement: an element not in the list fails the request, and
    /// leaves the list as it was.
    pub fn remove_list_element(&self, request: &ListElementRequest) -> Result<(), ObjectError> {
        self.change_list(request, |list| {
            for (number, element) in (1..).zip(&request.list_of_elements) {
                let at = list
                    .iter()
                    .position(|present| present == element)
                    .ok_or(ObjectError::ListElementNotFound { element: number })?;
                list.remove(at);
            }
            Ok(())
        })
    }

    /// Change a list property under the object's lock, so two changes at once
    /// both land.
    fn change_list(
        &self,
        request: &ListElementRequest,
        change: impl FnOnce(&mut Vec<PropertyValue>) -> Result<(), ObjectError>,
    ) -> Result<(), ObjectError> {
        // A list inside an array element is a datatype nothing here holds.
        if request.property_array_index.is_some() {
            return Err(ObjectError::PropertyIsNotArray);
        }
        self.check_writable(request.property_identifier)?;
        self.database.modify_property(
            request.object_identifier,
            request.property_identifier,
            |value| {
                let PropertyValue::List(mut list) = value else {
                    return Err(ObjectError::InvalidPropertyType);
                };
                change(&mut list)?;
                Ok(PropertyValue::List(list))
            },
        )
    }

    /// A recipient registering itself tells us where it is: bind the devices
    /// it names to the address the request came from.
    fn learn_recipients(&self, entries: &[PropertyValue], source: Option<SocketAddr>) {
        let Some(source) = source else { return };
        for entry in entries {
            if let PropertyValue::Destination(destination) = entry {
                if let crate::property::Recipient::Device(device) = destination.recipient {
                    self.addresses.learn(device, source);
                }
            }
        }
    }

    /// The whole array `property` becomes once element `index` is written.
    fn write_element(
        &self,
        request: &WritePropertyRequest,
        property: PropertyIdentifier,
        index: u32,
    ) -> Result<PropertyValue, ObjectError> {
        let PropertyValue::Array(mut values) = self
            .database
            .get_property(request.object_identifier, property)?
        else {
            return Err(ObjectError::PropertyIsNotArray);
        };
        // Element 0 is the length, and no array here can be resized.
        if index == 0 {
            return Err(ObjectError::WriteAccessDenied);
        }
        let slot = values
            .get_mut(index as usize - 1)
            .ok_or(ObjectError::InvalidArrayIndex)?;
        let element = crate::property::datatype::datatype(property)
            .map_or(Element::Any, |datatype| datatype.element());
        *slot = decode_one(element, &request.property_value)?;
        Ok(PropertyValue::Array(values))
    }

    /// Perform the writes in order, stopping at the first that fails: that one
    /// is returned with the reason, and those before it stand.
    pub fn write_property_multiple(
        &self,
        request: &WritePropertyMultipleRequest,
        source: Option<SocketAddr>,
    ) -> Result<(), (ObjectError, ObjectPropertyReference)> {
        for write in request.writes() {
            self.write_property(&write, source).map_err(|error| {
                (
                    error,
                    ObjectPropertyReference {
                        object_identifier: write.object_identifier,
                        property_identifier: write.property_identifier.into(),
                        array_index: write.property_array_index,
                    },
                )
            })?;
        }
        Ok(())
    }

    /// The largest APDU this device sends or receives, from its Device object.
    pub fn max_apdu_length_accepted(&self) -> usize {
        let device = self.database.get_device_id();
        unsigned_property(
            &self.database,
            device,
            PropertyIdentifier::MaxApduLengthAccepted,
        )
        .ok()
        .and_then(|length| usize::try_from(length).ok())
        .unwrap_or(usize::MAX)
    }

    pub fn i_am(&self) -> Result<IAmRequest, ObjectError> {
        let device = self.database.get_device_id();
        if device.object_type != ObjectType::Device {
            return Err(ObjectError::InvalidConfiguration(
                "object database has no Device object".to_string(),
            ));
        }

        let max_apdu = unsigned_property(
            &self.database,
            device,
            PropertyIdentifier::MaxApduLengthAccepted,
        )?;
        let vendor =
            unsigned_property(&self.database, device, PropertyIdentifier::VendorIdentifier)?;
        let segmentation = match self
            .read_property_values(device, PropertyIdentifier::SegmentationSupported, None)?
            .into_iter()
            .next()
            .ok_or(ObjectError::InvalidPropertyType)?
        {
            PropertyValue::Enumerated(value) => Segmentation::try_from(value)?,
            _ => return Err(ObjectError::InvalidPropertyType),
        };

        Ok(IAmRequest::new(
            device,
            max_apdu
                .try_into()
                .map_err(|_| ObjectError::InvalidPropertyType)?,
            segmentation,
            vendor
                .try_into()
                .map_err(|_| ObjectError::InvalidPropertyType)?,
        ))
    }
}

/// Where a confirmed service sits in Protocol_Services_Supported, for the
/// services this server executes.
///
/// BACnetServicesSupported and BACnetConfirmedServiceChoice are different
/// enumerations that happen to agree up to requestKey (25) and diverge after it:
/// subscribeCOVProperty is service choice 28 but bit 38, while bit 28 is
/// unconfirmedCOVNotification. Indexing the bit string by service choice would
/// therefore consult an unrelated bit — reading `false` for a service that is
/// supported, or `true` for one that is not.
///
/// `None` means this server does not execute the service, whatever the device
/// object advertises.
fn services_supported_bit(service: ConfirmedServiceChoice) -> Option<usize> {
    match service {
        ConfirmedServiceChoice::AcknowledgeAlarm => Some(0),
        ConfirmedServiceChoice::GetAlarmSummary => Some(3),
        ConfirmedServiceChoice::SubscribeCOV => Some(5),
        ConfirmedServiceChoice::AddListElement => Some(8),
        ConfirmedServiceChoice::RemoveListElement => Some(9),
        ConfirmedServiceChoice::ReadProperty => Some(12),
        ConfirmedServiceChoice::ReadPropertyMultiple => Some(14),
        ConfirmedServiceChoice::WriteProperty => Some(15),
        ConfirmedServiceChoice::WritePropertyMultiple => Some(16),
        ConfirmedServiceChoice::SubscribeCOVProperty => Some(38),
        ConfirmedServiceChoice::GetEventInformation => Some(39),
        _ => None,
    }
}

/// A GetEventInformation-ACK around its summaries: the ComplexAck header,
/// listOfEventSummaries' opening and closing tags, and moreEvents.
const PAGE_OVERHEAD: usize = 3 + 2 + 2;

/// The order GetEventInformation pages through objects in.
fn object_order(object: ObjectIdentifier) -> (u32, u32) {
    (u32::from(object.object_type), object.instance)
}

pub(crate) fn object_error_codes(error: &ObjectError) -> (u32, u32) {
    match error {
        ObjectError::NotFound | ObjectError::InstanceNotFound => (1, 31),
        ObjectError::PropertyNotFound | ObjectError::UnknownProperty => (2, 32),
        ObjectError::PropertyNotWritable | ObjectError::WriteAccessDenied => (2, 40),
        ObjectError::InvalidPropertyType => (2, 9),
        ObjectError::InvalidValue(_) => (2, 37),
        ObjectError::PropertyIsNotArray => (2, 50),
        ObjectError::InvalidArrayIndex => (2, 42),
        ObjectError::OptionalFunctionalityNotSupported => (2, 45),
        ObjectError::NoSpaceToAddListElement => (3, 19),
        ObjectError::NoSpaceToWriteProperty => (3, 20),
        ObjectError::InvalidTimeStamp => (5, 14),
        ObjectError::ListElementNotFound { .. } => (5, 81),
        ObjectError::TypeNotSupported | ObjectError::InvalidConfiguration(_) => (1, 0),
    }
}

fn select_array_value(
    value: PropertyValue,
    array_index: Option<u32>,
) -> Result<Vec<PropertyValue>, ObjectError> {
    match (value, array_index) {
        (PropertyValue::Array(values), None) | (PropertyValue::List(values), None) => Ok(values),
        (PropertyValue::Array(values), Some(0)) => {
            Ok(vec![PropertyValue::Unsigned(values.len() as u64)])
        }
        (PropertyValue::Array(values), Some(index)) => values
            .into_iter()
            .nth(index.saturating_sub(1) as usize)
            .map(|value| vec![value])
            .ok_or(ObjectError::InvalidArrayIndex),
        (PropertyValue::List(_), Some(_)) => Err(ObjectError::PropertyIsNotArray),
        (value, None) => Ok(vec![value]),
        (_, Some(_)) => Err(ObjectError::PropertyIsNotArray),
    }
}

fn unsigned_property(
    database: &ObjectDatabase,
    object: ObjectIdentifier,
    property: PropertyIdentifier,
) -> Result<u64, ObjectError> {
    match database.get_property(object, property)? {
        PropertyValue::Unsigned(value) => Ok(value),
        _ => Err(ObjectError::InvalidPropertyType),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::object::{AnalogValue, BacnetObject, Device};

    fn service_with_analog_value() -> ObjectService {
        let database = Arc::new(ObjectDatabase::new(Device::new(
            1234,
            "Test device".to_string(),
        )));
        database
            .add_object(Box::new(AnalogValue::new(1, "Setpoint".to_string())))
            .unwrap();
        ObjectService::new(database)
    }

    fn read_device_property(
        service: &ObjectService,
        property: PropertyIdentifier,
    ) -> Vec<PropertyValue> {
        service
            .read_property(&ReadPropertyRequest::new(
                service.database().get_device_id(),
                property,
            ))
            .unwrap()
            .property_values
    }

    fn service_with_class() -> ObjectService {
        let database = Arc::new(ObjectDatabase::new(Device::new(
            1234,
            "Test device".to_string(),
        )));
        database
            .add_object(Box::new(crate::object::NotificationClass::new(
                1,
                "Alarms".to_string(),
            )))
            .unwrap();
        ObjectService::new(database)
    }

    fn recipient(device: u32) -> PropertyValue {
        PropertyValue::Destination(crate::property::DestinationValue {
            valid_days: vec![true; 7],
            from_time: (0, 0, 0, 0),
            to_time: (23, 59, 59, 99),
            recipient: Recipient::Device(ObjectIdentifier::new(ObjectType::Device, device)),
            process_identifier: 1,
            issue_confirmed_notifications: false,
            transitions: vec![true; 3],
        })
    }

    fn adding(devices: impl IntoIterator<Item = u32>) -> ListElementRequest {
        ListElementRequest::new(
            ObjectIdentifier::new(ObjectType::NotificationClass, 1),
            PropertyIdentifier::RecipientList,
            devices.into_iter().map(recipient).collect(),
        )
    }

    /// As WriteProperty does: the device an entry names is at the sender.
    #[test]
    fn adding_a_recipient_learns_where_it_is() {
        let service = service_with_class();
        let sender = SocketAddr::from(([10, 0, 0, 5], 47808));
        service
            .add_list_element(&adding([9000]), Some(sender))
            .unwrap();
        assert_eq!(
            service
                .addresses()
                .lookup(ObjectIdentifier::new(ObjectType::Device, 9000)),
            Some(sender)
        );
    }

    #[test]
    fn a_removal_names_the_element_it_could_not_find() {
        let service = service_with_class();
        service.add_list_element(&adding([9000]), None).unwrap();
        assert!(matches!(
            service.remove_list_element(&adding([9000, 9001])),
            Err(ObjectError::ListElementNotFound { element: 2 })
        ));
    }

    /// Each change is read, made and written under one lock, so changes made
    /// together all land.
    #[test]
    fn list_changes_made_at_once_all_land() {
        let service = service_with_class();
        let threads: Vec<_> = (0..8u32)
            .map(|thread| {
                let service = service.clone();
                std::thread::spawn(move || {
                    for device in 0..50 {
                        service
                            .add_list_element(&adding([thread * 1000 + device]), None)
                            .unwrap();
                    }
                })
            })
            .collect();
        for thread in threads {
            thread.join().unwrap();
        }
        let PropertyValue::List(list) = service
            .database()
            .get_property(
                ObjectIdentifier::new(ObjectType::NotificationClass, 1),
                PropertyIdentifier::RecipientList,
            )
            .unwrap()
        else {
            panic!("Recipient_List is a list")
        };
        assert_eq!(list.len(), 8 * 50);
    }

    #[test]
    fn hosted_device_capabilities_follow_the_device_and_database() {
        let mut device = Device::new(1234, "Test device".to_string());
        device.protocol_services_supported =
            crate::object::ProtocolServicesSupported::READ_PROPERTY;
        device.segmentation_supported = Segmentation::Receive;
        let database = Arc::new(ObjectDatabase::new(device));
        database
            .add_object(Box::new(AnalogValue::new(1, "Setpoint".to_string())))
            .unwrap();
        let service = ObjectService::new(database);

        let services_value =
            read_device_property(&service, PropertyIdentifier::ProtocolServicesSupported);
        let [PropertyValue::BitString(services)] = services_value.as_slice() else {
            panic!("expected protocol services bit string")
        };
        assert_eq!(services.len(), 47);
        assert_eq!(
            services
                .iter()
                .enumerate()
                .filter_map(|(index, enabled)| enabled.then_some(index))
                .collect::<Vec<_>>(),
            vec![12]
        );

        let object_types_value =
            read_device_property(&service, PropertyIdentifier::ProtocolObjectTypesSupported);
        let [PropertyValue::BitString(object_types)] = object_types_value.as_slice() else {
            panic!("expected protocol object types bit string")
        };
        assert_eq!(object_types.len(), 63);
        assert!(object_types[u32::from(ObjectType::AnalogValue) as usize]);
        assert!(object_types[u32::from(ObjectType::Device) as usize]);

        assert_eq!(
            read_device_property(&service, PropertyIdentifier::SegmentationSupported),
            vec![PropertyValue::Enumerated(Segmentation::Receive as u32)]
        );
        assert_eq!(
            service.i_am().unwrap().segmentation_supported,
            Segmentation::Receive
        );
    }

    #[test]
    fn database_revision_is_maintained_by_the_hosted_database() {
        let service = service_with_analog_value();
        assert_eq!(
            read_device_property(&service, PropertyIdentifier::DatabaseRevision),
            vec![PropertyValue::Unsigned(2)]
        );

        let object = ObjectIdentifier::new(ObjectType::AnalogValue, 1);
        service
            .database()
            .set_property(
                object,
                PropertyIdentifier::PresentValue,
                PropertyValue::Real(22.0),
            )
            .unwrap();
        assert_eq!(
            read_device_property(&service, PropertyIdentifier::DatabaseRevision),
            vec![PropertyValue::Unsigned(2)]
        );

        service
            .database()
            .set_property(
                object,
                PropertyIdentifier::ObjectName,
                PropertyValue::CharacterString("Renamed setpoint".to_string()),
            )
            .unwrap();
        assert_eq!(
            read_device_property(&service, PropertyIdentifier::DatabaseRevision),
            vec![PropertyValue::Unsigned(3)]
        );
    }

    #[test]
    fn hosted_profile_exposes_required_device_and_analog_value_properties() {
        let service = service_with_analog_value();
        let device_properties = service
            .properties_for(service.database().get_device_id())
            .unwrap();
        for property in [
            PropertyIdentifier::ProtocolServicesSupported,
            PropertyIdentifier::ProtocolObjectTypesSupported,
            PropertyIdentifier::ObjectList,
            PropertyIdentifier::ApduTimeout,
            PropertyIdentifier::NumberOfApduRetries,
            PropertyIdentifier::DeviceAddressBinding,
            PropertyIdentifier::DatabaseRevision,
            PropertyIdentifier::PropertyList,
        ] {
            assert!(
                device_properties.contains(&property),
                "missing {property:?}"
            );
        }

        let analog_value = AnalogValue::new(1, "Setpoint".to_string());
        let analog_properties = analog_value.property_list();
        for property in [
            PropertyIdentifier::PresentValue,
            PropertyIdentifier::StatusFlags,
            PropertyIdentifier::EventState,
            PropertyIdentifier::OutOfService,
            PropertyIdentifier::Units,
            PropertyIdentifier::PriorityArray,
            PropertyIdentifier::RelinquishDefault,
        ] {
            assert!(
                analog_properties.contains(&property),
                "missing {property:?}"
            );
        }
    }

    #[test]
    fn indexed_writes_distinguish_arrays_from_scalar_properties() {
        let service = service_with_analog_value();
        let object = ObjectIdentifier::new(ObjectType::AnalogValue, 1);
        let mut request = WritePropertyRequest::new(
            object,
            PropertyIdentifier::PresentValue.into(),
            vec![0x44, 0x41, 0xA0, 0x00, 0x00],
        );
        request.property_array_index = Some(1);

        assert!(matches!(
            service.write_property(&request, None),
            Err(ObjectError::PropertyIsNotArray)
        ));

        // Priority_Array is an array, but written only through Present_Value.
        request.property_identifier = PropertyIdentifier::PriorityArray.into();
        assert!(matches!(
            service.write_property(&request, None),
            Err(ObjectError::PropertyNotWritable | ObjectError::WriteAccessDenied)
        ));
        request.property_array_index = Some(0);
        assert!(matches!(
            service.write_property(&request, None),
            Err(ObjectError::WriteAccessDenied)
        ));
        request.property_array_index = Some(17);
        assert!(matches!(
            service.write_property(&request, None),
            Err(ObjectError::InvalidArrayIndex)
        ));
    }
}

#[cfg(test)]
mod proprietary_tests {
    use super::*;
    use crate::object::{AnalogValue, Device};
    use crate::service::{PropertyReference, ReadAccessSpecification};

    fn vendor() -> PropertyIdentifier {
        PropertyIdentifier::from(32518)
    }

    #[test]
    fn a_proprietary_property_is_read_listed_and_part_of_all() {
        let database = Arc::new(ObjectDatabase::new(Device::new(1234, "D".to_string())));
        let object = ObjectIdentifier::new(ObjectType::AnalogValue, 1);
        database
            .add_object(Box::new(AnalogValue::new(1, "Setpoint".to_string())))
            .unwrap();
        database
            .set_proprietary_property(object, vendor(), PropertyValue::Real(1.5))
            .unwrap();
        let service = ObjectService::new(Arc::clone(&database));

        assert_eq!(
            service
                .read_property_values(object, vendor(), None)
                .unwrap(),
            vec![PropertyValue::Real(1.5)]
        );
        assert!(service
            .read_property_values(object, PropertyIdentifier::PropertyList, None)
            .unwrap()
            .contains(&PropertyValue::Enumerated(32518)));

        let all = service.read_property_multiple(&ReadPropertyMultipleRequest::new(vec![
            ReadAccessSpecification::new(
                object,
                vec![PropertyReference::new(PropertyIdentifier::All)],
            ),
        ]));
        assert!(all.read_access_results[0]
            .results
            .iter()
            .any(|result| result.property_identifier == vendor()));
    }

    #[test]
    fn a_proprietary_property_takes_only_the_datatype_it_holds() {
        let database = ObjectDatabase::new(Device::new(1234, "D".to_string()));
        let device = database.get_device_id();
        database
            .set_proprietary_property(device, vendor(), PropertyValue::Real(1.5))
            .unwrap();
        let write = |value| database.set_property_with_priority(device, vendor(), value, None);

        assert!(write(PropertyValue::Unsigned(2)).is_err());
        write(PropertyValue::Real(2.5)).unwrap();
        assert_eq!(
            database.get_property(device, vendor()).unwrap(),
            PropertyValue::Real(2.5)
        );
    }

    #[test]
    fn a_standard_property_cannot_be_made_proprietary() {
        let database = ObjectDatabase::new(Device::new(1234, "D".to_string()));
        assert!(database
            .set_proprietary_property(
                database.get_device_id(),
                PropertyIdentifier::Description,
                PropertyValue::CharacterString("no".to_string()),
            )
            .is_err());
    }
}

#[cfg(test)]
mod list_write_tests {
    use super::*;
    use crate::object::{Calendar, Device, Schedule};
    use crate::property::{
        encode_property_value, CalendarEntryValue, DailyScheduleValue, DateRangeValue,
        SpecialEventPeriod, SpecialEventValue, TimeValueValue,
    };

    fn at_six(value: f32) -> TimeValueValue {
        TimeValueValue {
            time: (6, 0, 0, 0),
            value: Box::new(PropertyValue::Real(value)),
        }
    }

    /// Everything a client writes to a list property, read from one object and
    /// written over the wire encoding into a blank one, must arrive whole.
    #[test]
    fn list_properties_written_whole_arrive_whole() {
        let database = Arc::new(ObjectDatabase::new(Device::new(1234, "D".to_string())));
        let christmas = CalendarEntryValue::Date(2026, 12, 24, 255);
        let new_year = CalendarEntryValue::Date(2026, 12, 31, 255);
        database
            .add_object(Box::new(
                Calendar::new(1, "Calendar from".to_string())
                    .with_entry(christmas)
                    .with_entry(new_year),
            ))
            .unwrap();
        database
            .add_object(Box::new(
                Schedule::new(1, "Schedule from".to_string())
                    .with_weekly_schedule(core::array::from_fn(|day| DailyScheduleValue {
                        time_values: vec![at_six(day as f32)],
                    }))
                    .with_effective_period(DateRangeValue {
                        start: (2026, 1, 1, 255),
                        end: (2026, 12, 31, 255),
                    })
                    .with_exception(SpecialEventValue {
                        period: SpecialEventPeriod::CalendarEntry(christmas),
                        time_values: vec![at_six(15.0)],
                        priority: 8,
                    }),
            ))
            .unwrap();
        database
            .add_object(Box::new(Calendar::new(2, "Calendar to".to_string())))
            .unwrap();
        database
            .add_object(Box::new(Schedule::new(2, "Schedule to".to_string())))
            .unwrap();
        let service = ObjectService::new(Arc::clone(&database));

        for (object_type, property) in [
            (ObjectType::Calendar, PropertyIdentifier::DateList),
            (ObjectType::Schedule, PropertyIdentifier::WeeklySchedule),
            (ObjectType::Schedule, PropertyIdentifier::ExceptionSchedule),
            (ObjectType::Schedule, PropertyIdentifier::EffectivePeriod),
        ] {
            let from = ObjectIdentifier::new(object_type, 1);
            let to = ObjectIdentifier::new(object_type, 2);
            let value = database.get_property(from, property).unwrap();
            let mut encoded = Vec::new();
            encode_property_value(&value, &mut encoded).unwrap();

            service
                .write_property(
                    &WritePropertyRequest::new(to, property.into(), encoded),
                    None,
                )
                .unwrap_or_else(|error| panic!("writing {property:?}: {error}"));
            assert_eq!(
                database.get_property(to, property).unwrap(),
                value,
                "{property:?}"
            );
        }
    }

    /// What real devices hold, read back exactly: a weekday on a wildcard
    /// date, a range open at both ends, a NULL time-value, and the priority 0
    /// some leave in an unused slot.
    #[test]
    fn odd_but_legal_schedule_values_survive_the_wire() {
        let values = [
            (
                PropertyIdentifier::EffectivePeriod,
                PropertyValue::DateRange(DateRangeValue {
                    start: (255, 255, 255, 255),
                    end: (255, 255, 255, 2),
                }),
            ),
            (
                PropertyIdentifier::ExceptionSchedule,
                PropertyValue::SpecialEvent(SpecialEventValue {
                    period: SpecialEventPeriod::CalendarEntry(CalendarEntryValue::Date(
                        255, 5, 17, 5,
                    )),
                    time_values: vec![TimeValueValue {
                        time: (0, 0, 0, 0),
                        value: Box::new(PropertyValue::Null),
                    }],
                    priority: 0,
                }),
            ),
        ];
        for (property, value) in values {
            let mut encoded = Vec::new();
            encode_property_value(&value, &mut encoded).unwrap();
            assert_eq!(
                crate::service::decode_values_for(property, &encoded).unwrap(),
                vec![value],
                "{property:?}"
            );
        }
    }
}

#[cfg(test)]
mod recipient_list_tests {
    use super::*;
    use crate::object::{Device, NotificationClass, ObjectType};
    use crate::property::{DestinationValue, Recipient};

    /// EEP registers the dingo gateway by writing Recipient_List, so a device has
    /// to accept a constructed BACnetDestination list. Decoding it generically
    /// fails, which the gateway surfaced as error-class property,
    /// error-code invalid-data-type.
    #[test]
    fn a_written_recipient_list_decodes_into_destinations() {
        let gateway = ObjectIdentifier::new(ObjectType::Device, 5785);
        let destination = DestinationValue {
            valid_days: vec![true; 7],
            from_time: (0, 0, 0, 0),
            to_time: (23, 59, 59, 99),
            recipient: Recipient::Device(gateway),
            process_identifier: 777,
            issue_confirmed_notifications: false,
            transitions: vec![true, true, true],
        };

        let mut encoded = Vec::new();
        destination.encode(&mut encoded).expect("encode");

        let value = decode_written_value(PropertyIdentifier::RecipientList, &encoded)
            .expect("recipient list should decode");

        match value {
            PropertyValue::List(entries) => {
                assert_eq!(entries.len(), 1);
                assert_eq!(entries[0], PropertyValue::Destination(destination));
            }
            other => panic!("unexpected value: {other:?}"),
        }
    }

    #[test]
    fn an_empty_recipient_list_clears_the_registration() {
        let value = decode_written_value(PropertyIdentifier::RecipientList, &[])
            .expect("empty list should decode");
        assert_eq!(value, PropertyValue::List(Vec::new()));
    }

    /// End to end through the service, the way a WriteProperty request arrives.
    #[test]
    fn writing_recipient_list_through_the_service_registers_a_recipient() {
        let database = Arc::new(ObjectDatabase::new(Device::new(
            1234,
            "Alarm device".to_string(),
        )));
        database
            .add_object(Box::new(NotificationClass::new(1, "NC".to_string())))
            .expect("add notification class");
        let service = ObjectService::new(Arc::clone(&database));

        let gateway = ObjectIdentifier::new(ObjectType::Device, 5785);
        let destination = DestinationValue {
            valid_days: vec![true; 7],
            from_time: (0, 0, 0, 0),
            to_time: (23, 59, 59, 99),
            recipient: Recipient::Device(gateway),
            process_identifier: 777,
            issue_confirmed_notifications: false,
            transitions: vec![true, true, true],
        };
        let mut encoded = Vec::new();
        destination.encode(&mut encoded).expect("encode");

        let request = WritePropertyRequest::new(
            ObjectIdentifier::new(ObjectType::NotificationClass, 1),
            PropertyIdentifier::RecipientList.into(),
            encoded,
        );
        service
            .write_property(&request, Some("192.168.6.1:47808".parse().unwrap()))
            .expect("write accepted");

        let stored = database
            .get_property(
                ObjectIdentifier::new(ObjectType::NotificationClass, 1),
                PropertyIdentifier::RecipientList,
            )
            .expect("read back");
        assert_eq!(
            stored,
            PropertyValue::List(vec![PropertyValue::Destination(destination)])
        );
    }
}

#[cfg(test)]
mod cov_subscription_tests {
    use super::*;
    use crate::object::{AnalogValue, Device};

    fn service() -> ObjectService {
        let database = Arc::new(ObjectDatabase::new(Device::new(1234, "Test".to_string())));
        database
            .add_object(Box::new(AnalogValue::new(1, "Zone".to_string())))
            .unwrap();
        ObjectService::new(database)
    }

    fn subscriber() -> SocketAddr {
        "192.168.6.1:47808".parse().unwrap()
    }

    fn request(lifetime: Option<u32>, confirmed: Option<bool>) -> SubscribeCovRequest {
        SubscribeCovRequest {
            subscriber_process_identifier: 777,
            monitored_object_identifier: ObjectIdentifier::new(ObjectType::AnalogValue, 1),
            issue_confirmed_notifications: confirmed,
            lifetime,
        }
    }

    #[test]
    fn a_full_subscription_table_is_no_space_to_add_list_element() {
        let service = service();
        service.subscriptions().set_limits(crate::cov::CovLimits {
            total: None,
            per_object: Some(1),
        });
        service
            .subscribe_cov(&request(Some(60), Some(false)), Some(subscriber()))
            .unwrap();

        let mut another = request(Some(60), Some(false));
        another.subscriber_process_identifier = 778;
        let error = service
            .subscribe_cov(&another, Some(subscriber()))
            .unwrap_err();
        assert_eq!(object_error_codes(&error), (3, 19));
    }

    #[test]
    fn subscribing_records_the_subscriber_and_its_preferences() {
        let service = service();
        service
            .subscribe_cov(&request(Some(3600), Some(true)), Some(subscriber()))
            .expect("subscribe");

        let held = service.subscriptions().all();
        assert_eq!(held.len(), 1);
        assert_eq!(held[0].key.process_identifier, 777);
        assert_eq!(held[0].key.address, subscriber());
        assert!(held[0].confirmed);
        assert_eq!(
            held[0].expires_at,
            Some(3600),
            "lifetime against a zero clock"
        );
    }

    /// Both optional fields absent is BACnet's way of cancelling.
    #[test]
    fn a_request_without_lifetime_or_confirmation_cancels() {
        let service = service();
        service
            .subscribe_cov(&request(Some(3600), Some(false)), Some(subscriber()))
            .expect("subscribe");
        assert_eq!(service.subscriptions().len(), 1);

        service
            .subscribe_cov(&request(None, None), Some(subscriber()))
            .expect("cancel");
        assert!(service.subscriptions().is_empty());
    }

    #[test]
    fn cancelling_something_never_subscribed_still_succeeds() {
        let service = service();
        assert!(service
            .subscribe_cov(&request(None, None), Some(subscriber()))
            .is_ok());
    }

    #[test]
    fn a_zero_lifetime_means_until_cancelled() {
        let service = service();
        service
            .subscribe_cov(&request(Some(0), Some(false)), Some(subscriber()))
            .expect("subscribe");
        assert_eq!(service.subscriptions().all()[0].expires_at, None);
    }

    #[test]
    fn subscribing_to_a_missing_object_is_refused() {
        let service = service();
        let mut missing = request(Some(60), Some(false));
        missing.monitored_object_identifier = ObjectIdentifier::new(ObjectType::AnalogValue, 99);

        assert!(matches!(
            service.subscribe_cov(&missing, Some(subscriber())),
            Err(ObjectError::NotFound)
        ));
    }

    #[test]
    fn a_subscription_without_a_source_address_is_refused() {
        let service = service();
        assert!(service
            .subscribe_cov(&request(Some(60), Some(false)), None)
            .is_err());
    }

    #[test]
    fn the_service_advertises_subscribe_cov() {
        assert!(service().supports_confirmed_service(ConfirmedServiceChoice::SubscribeCOV));
    }

    /// Service choice 28 has to be looked up as BACnetServicesSupported bit 38.
    /// Indexed by service choice it lands on unconfirmedCOVNotification, which a
    /// hosted device leaves clear — so the subscribe would be rejected as
    /// unrecognized however loudly the device advertised the service.
    #[test]
    fn the_service_advertises_subscribe_cov_property() {
        assert!(service().supports_confirmed_service(ConfirmedServiceChoice::SubscribeCOVProperty));
    }

    /// The converse mistake: ReadRange is service choice 26, which is I-Am's bit
    /// in the services-supported string and always set on a hosted device.
    #[test]
    fn a_service_this_server_does_not_execute_is_not_advertised() {
        assert!(!service().supports_confirmed_service(ConfirmedServiceChoice::ReadRange));
    }

    fn property_request(
        property: PropertyIdentifier,
        lifetime: Option<u32>,
        confirmed: Option<bool>,
    ) -> SubscribeCovPropertyRequest {
        SubscribeCovPropertyRequest {
            subscriber_process_identifier: 777,
            monitored_object_identifier: ObjectIdentifier::new(ObjectType::AnalogValue, 1),
            issue_confirmed_notifications: confirmed,
            lifetime,
            monitored_property: crate::service::PropertyReference::new(property),
            cov_increment: None,
        }
    }

    #[test]
    fn subscribing_to_a_property_records_what_it_watches() {
        let service = service();
        let mut request =
            property_request(PropertyIdentifier::PresentValue, Some(3600), Some(true));
        request.cov_increment = Some(2.5);
        service
            .subscribe_cov_property(&request, Some(subscriber()))
            .expect("subscribe");

        let held = service.subscriptions().all();
        assert_eq!(held.len(), 1);
        assert_eq!(
            held[0].key.monitored_property,
            Some(PropertyIdentifier::PresentValue)
        );
        assert_eq!(held[0].cov_increment, Some(2.5));
        assert!(held[0].confirmed);
    }

    /// A property subscription and a plain one on the same object are different
    /// subscriptions: they watch different things and are cancelled separately.
    #[test]
    fn a_property_subscription_does_not_replace_the_plain_one() {
        let service = service();
        service
            .subscribe_cov(&request(Some(3600), Some(false)), Some(subscriber()))
            .expect("subscribe");
        service
            .subscribe_cov_property(
                &property_request(PropertyIdentifier::PresentValue, Some(3600), Some(false)),
                Some(subscriber()),
            )
            .expect("subscribe");

        assert_eq!(service.subscriptions().len(), 2);
    }

    #[test]
    fn cancelling_a_property_subscription_leaves_the_others() {
        let service = service();
        for property in [
            PropertyIdentifier::PresentValue,
            PropertyIdentifier::StatusFlags,
        ] {
            service
                .subscribe_cov_property(
                    &property_request(property, Some(3600), Some(false)),
                    Some(subscriber()),
                )
                .expect("subscribe");
        }
        assert_eq!(service.subscriptions().len(), 2);

        service
            .subscribe_cov_property(
                &property_request(PropertyIdentifier::PresentValue, None, None),
                Some(subscriber()),
            )
            .expect("cancel");

        let held = service.subscriptions().all();
        assert_eq!(held.len(), 1);
        assert_eq!(
            held[0].key.monitored_property,
            Some(PropertyIdentifier::StatusFlags),
            "the one that was not named survives"
        );
    }

    fn active_subscriptions(service: &ObjectService) -> Vec<CovSubscriptionValue> {
        let values = service
            .read_property(&ReadPropertyRequest::new(
                service.database().get_device_id(),
                PropertyIdentifier::ActiveCovSubscriptions,
            ))
            .expect("read Active_COV_Subscriptions")
            .property_values;

        // A list-valued property arrives as its entries: the response carries the
        // values of the property, and a list is several of them.
        values
            .iter()
            .map(|entry| match entry {
                PropertyValue::CovSubscription(subscription) => subscription.clone(),
                other => panic!("expected a subscription, got {other:?}"),
            })
            .collect()
    }

    /// What a workstation asks the device when it wants to know who is watching
    /// what -- including whether the subscription it thinks it holds is there.
    #[test]
    fn a_subscription_appears_in_active_cov_subscriptions() {
        let service = service();
        service.subscriptions().set_now(100);
        service
            .subscribe_cov(&request(Some(3600), Some(true)), Some(subscriber()))
            .expect("subscribe");

        let active = active_subscriptions(&service);

        assert_eq!(active.len(), 1);
        assert_eq!(active[0].recipient.process_identifier, 777);
        assert_eq!(
            active[0].recipient.recipient,
            Recipient::Address(BacnetAddress {
                network: 0,
                mac_address: vec![192, 168, 6, 1, 0xBA, 0xC0],
            }),
            "the address it subscribed from, as a BACnet/IP MAC"
        );
        assert!(active[0].issue_confirmed_notifications);
        assert_eq!(active[0].time_remaining, 3600);
        assert_eq!(
            active[0].monitored_property.object_identifier,
            ObjectIdentifier::new(ObjectType::AnalogValue, 1)
        );
        assert_eq!(
            active[0].monitored_property.property_identifier,
            PropertyIdentifier::PresentValue,
            "a plain SubscribeCOV names no property, but the field is not optional"
        );
    }

    /// The lifetime the subscriber has left, not the one it asked for.
    #[test]
    fn time_remaining_counts_down_with_the_engine_clock() {
        let service = service();
        service.subscriptions().set_now(100);
        service
            .subscribe_cov(&request(Some(600), Some(false)), Some(subscriber()))
            .expect("subscribe");

        service.subscriptions().set_now(400);
        assert_eq!(active_subscriptions(&service)[0].time_remaining, 300);

        service.subscriptions().set_now(700);
        assert_eq!(
            active_subscriptions(&service)[0].time_remaining,
            0,
            "past its expiry it has none left, until the engine sweeps it"
        );
    }

    /// A subscription with no lifetime lasts until it is cancelled, which the
    /// standard reports as zero remaining rather than as an absent field.
    #[test]
    fn a_subscription_that_never_expires_reports_no_time_remaining() {
        let service = service();
        service
            .subscribe_cov(&request(Some(0), Some(false)), Some(subscriber()))
            .expect("subscribe");

        assert_eq!(active_subscriptions(&service)[0].time_remaining, 0);
    }

    #[test]
    fn a_property_subscription_reports_the_property_and_its_increment() {
        let service = service();
        let mut request = property_request(PropertyIdentifier::StatusFlags, Some(60), Some(false));
        request.cov_increment = Some(2.5);
        service
            .subscribe_cov_property(&request, Some(subscriber()))
            .expect("subscribe");

        let active = active_subscriptions(&service);

        assert_eq!(
            active[0].monitored_property.property_identifier,
            PropertyIdentifier::StatusFlags
        );
        assert_eq!(active[0].cov_increment, Some(2.5));
    }

    #[test]
    fn a_cancelled_subscription_leaves_the_list() {
        let service = service();
        service
            .subscribe_cov(&request(Some(3600), Some(false)), Some(subscriber()))
            .expect("subscribe");
        service
            .subscribe_cov(&request(None, None), Some(subscriber()))
            .expect("cancel");

        assert!(
            active_subscriptions(&service).is_empty(),
            "a device with no subscribers reports an empty list, not an error"
        );
    }

    /// A HashMap iterates in whatever order it likes. A workstation polling the
    /// property would see the rows shuffle, and a diff of two reads would be
    /// noise.
    #[test]
    fn the_list_is_ordered_the_same_way_every_read() {
        let service = service();
        for process in [903, 12, 461] {
            let mut plain = request(Some(3600), Some(false));
            plain.subscriber_process_identifier = process;
            service
                .subscribe_cov(&plain, Some(subscriber()))
                .expect("subscribe");
        }

        let processes: Vec<_> = active_subscriptions(&service)
            .iter()
            .map(|subscription| subscription.recipient.process_identifier)
            .collect();

        assert_eq!(processes, vec![12, 461, 903]);
        assert_eq!(
            active_subscriptions(&service)
                .iter()
                .map(|subscription| subscription.recipient.process_identifier)
                .collect::<Vec<_>>(),
            processes,
            "and the same again on the next read"
        );
    }

    /// It is a property of the Device object alone, and a client asking for
    /// every property should be told it is there.
    #[test]
    fn the_device_lists_the_property_and_other_objects_do_not() {
        let service = service();
        let device = service.database().get_device_id();

        assert!(service
            .properties_for(device)
            .expect("device properties")
            .contains(&PropertyIdentifier::ActiveCovSubscriptions));
        assert!(!service
            .properties_for(ObjectIdentifier::new(ObjectType::AnalogValue, 1))
            .expect("object properties")
            .contains(&PropertyIdentifier::ActiveCovSubscriptions));
        assert!(
            service
                .read_property(&ReadPropertyRequest::new(
                    ObjectIdentifier::new(ObjectType::AnalogValue, 1),
                    PropertyIdentifier::ActiveCovSubscriptions,
                ))
                .is_err(),
            "an analog value has no subscription list of its own"
        );
    }

    /// Unknown object and unknown property are different mistakes, and the
    /// subscriber is told which one it made.
    #[test]
    fn subscribing_to_a_property_the_object_lacks_is_refused() {
        let service = service();
        assert!(matches!(
            service.subscribe_cov_property(
                &property_request(PropertyIdentifier::NumberOfStates, Some(60), Some(false)),
                Some(subscriber())
            ),
            Err(ObjectError::UnknownProperty)
        ));

        let mut missing = property_request(PropertyIdentifier::PresentValue, Some(60), Some(false));
        missing.monitored_object_identifier = ObjectIdentifier::new(ObjectType::AnalogValue, 99);
        assert!(matches!(
            service.subscribe_cov_property(&missing, Some(subscriber())),
            Err(ObjectError::NotFound)
        ));
        assert!(service.subscriptions().is_empty());
    }

    #[test]
    fn subscribing_to_one_element_of_an_array_is_refused() {
        let service = service();
        let mut request =
            property_request(PropertyIdentifier::PriorityArray, Some(60), Some(false));
        request.monitored_property = crate::service::PropertyReference::with_array_index(
            PropertyIdentifier::PriorityArray,
            3,
        );

        assert!(matches!(
            service.subscribe_cov_property(&request, Some(subscriber())),
            Err(ObjectError::OptionalFunctionalityNotSupported)
        ));
    }

    #[test]
    fn a_subscribe_request_round_trips_through_the_wire() {
        let original = request(Some(3600), Some(true));
        let mut encoded = Vec::new();
        original.encode(&mut encoded).expect("encode");

        let decoded = SubscribeCovRequest::decode(&encoded).expect("decode");
        assert_eq!(decoded.subscriber_process_identifier, 777);
        assert_eq!(
            decoded.monitored_object_identifier,
            original.monitored_object_identifier
        );
        assert_eq!(decoded.issue_confirmed_notifications, Some(true));
        assert_eq!(decoded.lifetime, Some(3600), "must not truncate to a byte");
        assert!(!decoded.is_cancellation());
    }

    #[test]
    fn a_cancellation_round_trips_as_one() {
        let mut encoded = Vec::new();
        request(None, None).encode(&mut encoded).expect("encode");
        assert!(SubscribeCovRequest::decode(&encoded)
            .expect("decode")
            .is_cancellation());
    }
}

#[cfg(test)]
mod writable_tests {
    use super::*;
    use crate::object::{
        AnalogInput, AnalogOutput, AnalogValue, BacnetObject, BinaryInput, BinaryOutput, BinaryPV,
        BinaryValue, Calendar, Device, MultiStateInput, MultiStateOutput, MultiStateValue,
        NotificationClass, Schedule,
    };
    use crate::property::encode_property_value;

    fn write(
        service: &ObjectService,
        object: ObjectIdentifier,
        property: PropertyIdentifier,
        value: &PropertyValue,
    ) -> Result<(), ObjectError> {
        let values = match value {
            PropertyValue::Array(values) | PropertyValue::List(values) => values.as_slice(),
            single => std::slice::from_ref(single),
        };
        let mut encoded = Vec::new();
        for value in values {
            encode_property_value(value, &mut encoded).unwrap();
        }
        service.write_property(
            &WritePropertyRequest::new(object, property.into(), encoded),
            None,
        )
    }

    /// Calculated by the object, or what the object is.
    const NEVER: &[PropertyIdentifier] = &[
        PropertyIdentifier::ObjectIdentifier,
        PropertyIdentifier::ObjectType,
        PropertyIdentifier::StatusFlags,
        PropertyIdentifier::EventState,
        PropertyIdentifier::PriorityArray,
        PropertyIdentifier::AckedTransitions,
        PropertyIdentifier::EventTimeStamps,
    ];

    /// What an object reports, it takes back, whatever the type.
    #[test]
    fn every_property_can_be_written_with_what_it_reads_as() {
        let input = AnalogInput::new(1, "AI".into()).with_out_of_range_reporting(
            1,
            Some(1.0),
            Some(9.0),
            0.5,
        );
        let objects: Vec<Box<dyn BacnetObject>> = vec![
            Box::new(input),
            Box::new(AnalogOutput::new(1, "AO".into())),
            Box::new(AnalogValue::new(1, "AV".into())),
            Box::new(
                BinaryInput::new(1, "BI".into()).with_intrinsic_reporting(1, BinaryPV::Active),
            ),
            Box::new(BinaryOutput::new(1, "BO".into())),
            Box::new(BinaryValue::new(1, "BV".into())),
            Box::new(MultiStateInput::new(1, "MSI".into(), 3)),
            Box::new(MultiStateOutput::new(1, "MSO".into(), 3)),
            Box::new(
                MultiStateValue::new(1, "MSV".into(), 3).with_intrinsic_reporting(1, vec![2, 3]),
            ),
            Box::new(NotificationClass::new(1, "NC".into())),
            Box::new(Schedule::new(1, "SCH".into())),
            Box::new(Calendar::new(1, "CAL".into())),
        ];
        let database = Arc::new(ObjectDatabase::new(Device::new(1, "D".into())));
        for object in objects {
            database.add_object(object).unwrap();
        }
        let service = ObjectService::new(Arc::clone(&database));

        let mut refused = Vec::new();
        for object in database.get_all_objects() {
            if object.object_type == ObjectType::Device {
                continue;
            }
            for property in database.property_list(object).unwrap() {
                let value = database.get_property(object, property).unwrap();
                let calculated = NEVER.contains(&property)
                    || matches!(
                        (object.object_type, property),
                        // Its own instance number.
                        (
                            ObjectType::NotificationClass,
                            PropertyIdentifier::NotificationClass
                        ) | (
                            ObjectType::AnalogInput
                                | ObjectType::BinaryInput
                                | ObjectType::MultiStateInput
                                | ObjectType::Schedule
                                | ObjectType::Calendar,
                            PropertyIdentifier::PresentValue
                        )
                    );
                let writable = database
                    .with_object(object, |object| object.is_property_writable(property))
                    .unwrap();
                let taken = write(&service, object, property, &value).is_ok();
                if taken == calculated || writable == calculated {
                    refused.push((object, property, writable, taken));
                }
            }
        }
        assert!(refused.is_empty(), "{refused:#?}");
    }

    fn multistate() -> (Arc<ObjectDatabase>, ObjectService, ObjectIdentifier) {
        let database = Arc::new(ObjectDatabase::new(Device::new(1, "D".into())));
        database
            .add_object(Box::new(MultiStateValue::new(1, "Mode".into(), 3)))
            .unwrap();
        let service = ObjectService::new(Arc::clone(&database));
        (
            database,
            service,
            ObjectIdentifier::new(ObjectType::MultiStateValue, 1),
        )
    }

    #[test]
    fn the_states_and_their_texts_change_number_together() {
        use PropertyIdentifier as P;
        let (database, service, mode) = multistate();
        let texts = |texts: &[&str]| {
            PropertyValue::Array(
                texts
                    .iter()
                    .map(|text| PropertyValue::CharacterString(text.to_string()))
                    .collect(),
            )
        };

        write(&service, mode, P::StateText, &texts(&["Off", "On"])).unwrap();
        assert_eq!(
            database.get_property(mode, P::NumberOfStates).unwrap(),
            PropertyValue::Unsigned(2)
        );
        write(
            &service,
            mode,
            P::NumberOfStates,
            &PropertyValue::Unsigned(3),
        )
        .unwrap();
        assert_eq!(
            database.get_property(mode, P::StateText).unwrap(),
            texts(&["Off", "On", "State 3"])
        );

        // State 3 is in use, so it stays.
        write(&service, mode, P::PresentValue, &PropertyValue::Unsigned(3)).unwrap();
        assert!(write(
            &service,
            mode,
            P::NumberOfStates,
            &PropertyValue::Unsigned(2)
        )
        .is_err());
        assert!(write(&service, mode, P::StateText, &texts(&["Off"])).is_err());
        assert!(matches!(
            write(
                &service,
                mode,
                P::NumberOfStates,
                &PropertyValue::Unsigned(u64::MAX)
            ),
            Err(ObjectError::NoSpaceToWriteProperty)
        ));
    }

    #[test]
    fn a_new_relinquish_default_shows_only_while_nothing_is_commanded() {
        use PropertyIdentifier as P;
        let (database, service, mode) = multistate();
        let present = || database.get_property(mode, P::PresentValue).unwrap();

        write(
            &service,
            mode,
            P::RelinquishDefault,
            &PropertyValue::Unsigned(2),
        )
        .unwrap();
        assert_eq!(present(), PropertyValue::Unsigned(2));
        write(&service, mode, P::PresentValue, &PropertyValue::Unsigned(3)).unwrap();
        write(
            &service,
            mode,
            P::RelinquishDefault,
            &PropertyValue::Unsigned(1),
        )
        .unwrap();
        assert_eq!(present(), PropertyValue::Unsigned(3));
        assert!(write(
            &service,
            mode,
            P::RelinquishDefault,
            &PropertyValue::Unsigned(4)
        )
        .is_err());
    }

    #[test]
    fn a_disabled_limit_does_not_alarm() {
        use PropertyIdentifier as P;
        let mut value =
            AnalogValue::new(1, "AV".into()).with_out_of_range_reporting(1, None, Some(5.0), 0.0);
        value.present_value = 9.0;
        let state = |value: &AnalogValue| value.evaluate_alarm().unwrap().desired_state;
        assert_eq!(state(&value), crate::object::EventState::HighLimit);

        let bits = |low, high| PropertyValue::BitString(vec![low, high]);
        assert!(value
            .set_property(P::LimitEnable, bits(true, true))
            .is_err());
        value
            .set_property(P::LimitEnable, bits(false, false))
            .unwrap();
        assert_eq!(
            value.get_property(P::LimitEnable).unwrap(),
            bits(false, false)
        );
        assert_eq!(state(&value), crate::object::EventState::Normal);
    }

    #[test]
    fn a_read_only_property_is_refused_to_clients_but_not_to_the_device() {
        use PropertyIdentifier as P;
        let (database, service, mode) = multistate();
        service.set_read_only(vec![P::Description]);
        let text = PropertyValue::CharacterString("x".into());

        assert!(matches!(
            write(&service, mode, P::Description, &text),
            Err(ObjectError::WriteAccessDenied)
        ));
        database.set_property(mode, P::Description, text).unwrap();
        service.set_read_only(Vec::new());
        write(
            &service,
            mode,
            P::Description,
            &PropertyValue::CharacterString("y".into()),
        )
        .unwrap();
    }
}
