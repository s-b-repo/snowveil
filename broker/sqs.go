package main

import (
	"context"
	"log"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/sqs"
	"github.com/aws/aws-sdk-go-v2/service/sqs/types"
	"gitlab.torproject.org/tpo/anti-censorship/pluggable-transports/snowflake/v2/common/messages"
	"gitlab.torproject.org/tpo/anti-censorship/pluggable-transports/snowflake/v2/common/sqsclient"
)

const (
	cleanupThreshold = -2 * time.Minute

	// defaultSQSWorkerCount bounds the number of messages handled at the
	// same time. Each message can take up to ClientTimeout seconds, so
	// handling them unbounded would let a burst of traffic fan out into a
	// large number of goroutines and SQS API calls.
	defaultSQSWorkerCount = 10

	// sqsPollBackoffMax is the longest we wait before retrying a failed
	// poll of the broker's queue.
	sqsPollBackoffMax = time.Minute
)

// sqsClientIDPattern matches the client IDs used by the SQS rendezvous method
// (hex-encoded 8 bytes). A client ID is concatenated into an SQS queue name,
// so anything outside this character set could be used to address a queue it
// was not meant to reach.
var sqsClientIDPattern = regexp.MustCompile(`^[0-9a-fA-F]{8,64}$`)

// isValidSQSClientID reports whether clientID is safe to use as part of an SQS
// queue name.
func isValidSQSClientID(clientID string) bool {
	return sqsClientIDPattern.MatchString(clientID)
}

type sqsHandler struct {
	SQSClient       sqsclient.SQSClient
	SQSQueueURL     *string
	IPC             *IPC
	cleanupInterval time.Duration
	// numWorkers is how many messages may be handled concurrently. Zero
	// means defaultSQSWorkerCount.
	numWorkers int
}

func (r *sqsHandler) pollMessages(ctx context.Context, chn chan<- *types.Message) {
	backoff := time.Second
	for {
		select {
		case <-ctx.Done():
			// if context is cancelled
			return
		default:
			res, err := r.SQSClient.ReceiveMessage(ctx, &sqs.ReceiveMessageInput{
				QueueUrl:            r.SQSQueueURL,
				MaxNumberOfMessages: 10,
				WaitTimeSeconds:     15,
				MessageAttributeNames: []string{
					string(types.QueueAttributeNameAll),
				},
			})

			if err != nil {
				log.Printf("SQSHandler: encountered error while polling for messages: %v\n", err)
				// Back off so that a persistent failure (credentials,
				// throttling) does not turn into a busy loop of API calls.
				select {
				case <-ctx.Done():
					return
				case <-time.After(backoff):
				}
				if backoff *= 2; backoff > sqsPollBackoffMax {
					backoff = sqsPollBackoffMax
				}
				continue
			}
			backoff = time.Second

			for _, message := range res.Messages {
				select {
				case chn <- &message:
				case <-ctx.Done():
					return
				}
			}
		}
	}
}

func (r *sqsHandler) cleanupClientQueues(ctx context.Context) {
	ticker := time.NewTicker(r.cleanupInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			// if context is cancelled
			return
		case <-ticker.C:
		}
		// Runs at fixed intervals to clean up any client queues that were last changed more than 2 minutes ago
		{
			// Don't start a pass if the context was canceled while the
			// ticker was already firing.
			select {
			case <-ctx.Done():
				return
			default:
			}
			queueURLsList := []string{}
			var nextToken *string
			for {
				res, err := r.SQSClient.ListQueues(ctx, &sqs.ListQueuesInput{
					QueueNamePrefix: aws.String("snowflake-client-"),
					MaxResults:      aws.Int32(1000),
					NextToken:       nextToken,
				})
				if err != nil {
					log.Printf("SQSHandler: encountered error while retrieving client queues to clean up: %v\n", err)
					// client queues will be cleaned up the next time the cleanup operation is triggered automatically
					break
				}
				queueURLsList = append(queueURLsList, res.QueueUrls...)
				if res.NextToken == nil {
					break
				} else {
					nextToken = res.NextToken
				}
			}

			numDeleted := 0
			cleanupCutoff := time.Now().Add(cleanupThreshold)
			for _, queueURL := range queueURLsList {
				if !strings.Contains(queueURL, "snowflake-client-") {
					continue
				}
				res, err := r.SQSClient.GetQueueAttributes(ctx, &sqs.GetQueueAttributesInput{
					QueueUrl:       aws.String(queueURL),
					AttributeNames: []types.QueueAttributeName{types.QueueAttributeNameLastModifiedTimestamp},
				})
				if err != nil {
					// According to the AWS SQS docs, the deletion process for a queue can take up to 60 seconds. So the queue
					// can be in the process of being deleted, but will still be returned by the ListQueues operation, but
					// fail when we try to GetQueueAttributes for the queue
					continue
				}
				lastModifiedInt64, err := strconv.ParseInt(res.Attributes[string(types.QueueAttributeNameLastModifiedTimestamp)], 10, 64)
				if err != nil {
					log.Printf("SQSHandler: encountered invalid lastModifiedTimetamp value from client queue %s: %v\n", queueURL, err)
					continue
				}
				lastModified := time.Unix(lastModifiedInt64, 0)
				if lastModified.Before(cleanupCutoff) {
					_, err := r.SQSClient.DeleteQueue(ctx, &sqs.DeleteQueueInput{
						QueueUrl: aws.String(queueURL),
					})
					if err != nil {
						log.Printf("SQSHandler: encountered error when deleting client queue %s: %v\n", queueURL, err)
						continue
					} else {
						numDeleted += 1
					}

				}
			}
			if numDeleted > 0 {
				log.Printf("SQSHandler: deleted %d idle client queues\n", numDeleted)
			}
		}
	}
}

func (r *sqsHandler) handleMessage(mainCtx context.Context, message *types.Message) {
	var encPollReq []byte
	var response []byte
	var err error

	ctx, cancel := context.WithTimeout(mainCtx, ClientTimeout*time.Second)
	defer cancel()

	clientID := message.MessageAttributes["ClientID"].StringValue
	if clientID == nil {
		log.Println("SQSHandler: got SDP offer in SQS message with no client ID. ignoring this message.")
		return
	}
	if !isValidSQSClientID(*clientID) {
		log.Printf("SQSHandler: ignoring SQS message with unusable client ID %q\n", *clientID)
		return
	}

	res, err := r.SQSClient.CreateQueue(ctx, &sqs.CreateQueueInput{
		QueueName: aws.String("snowflake-client-" + *clientID),
	})
	if err != nil {
		log.Printf("SQSHandler: error encountered when creating answer queue for client %s: %v\n", *clientID, err)
		return
	}
	answerSQSURL := res.QueueUrl

	encPollReq = []byte(*message.Body)

	arg := messages.Arg{
		Body:             encPollReq,
		RemoteAddr:       "",
		RendezvousMethod: messages.RendezvousSqs,
		Context:          ctx,
	}
	err = r.IPC.ClientOffers(arg, &response)

	if err != nil {
		log.Printf("SQSHandler: error encountered when handling message: %v\n", err)
		return
	}

	if _, err := r.SQSClient.SendMessage(ctx, &sqs.SendMessageInput{
		QueueUrl:    answerSQSURL,
		MessageBody: aws.String(string(response)),
	}); err != nil {
		log.Printf("SQSHandler: error encountered when sending answer to client %s: %v\n", *clientID, err)
	}
}

func (r *sqsHandler) deleteMessage(context context.Context, message *types.Message) {
	if _, err := r.SQSClient.DeleteMessage(context, &sqs.DeleteMessageInput{
		QueueUrl:      r.SQSQueueURL,
		ReceiptHandle: message.ReceiptHandle,
	}); err != nil {
		log.Printf("SQSHandler: error encountered when deleting message: %v\n", err)
	}
}

func newSQSHandler(context context.Context, client sqsclient.SQSClient, sqsQueueName string, region string, i *IPC) (*sqsHandler, error) {
	// Creates the queue if a queue with the same name doesn't exist. If a queue with the same name and attributes
	// already exists, then nothing will happen. If a queue with the same name, but different attributes exists, then
	// an error will be returned
	res, err := client.CreateQueue(context, &sqs.CreateQueueInput{
		QueueName: aws.String(sqsQueueName),
		Attributes: map[string]string{
			"MessageRetentionPeriod": strconv.FormatInt(int64((5 * time.Minute).Seconds()), 10),
		},
	})

	if err != nil {
		return nil, err
	}

	return &sqsHandler{
		SQSClient:       client,
		SQSQueueURL:     res.QueueUrl,
		IPC:             i,
		cleanupInterval: time.Second * 30,
		numWorkers:      defaultSQSWorkerCount,
	}, nil
}

// workerCount returns the configured concurrency, falling back to the default.
func (r *sqsHandler) workerCount() int {
	if r.numWorkers <= 0 {
		return defaultSQSWorkerCount
	}
	return r.numWorkers
}

// PollAndHandleMessages polls the broker's queue and hands messages to a fixed
// pool of workers. Handling is bounded so that a burst of messages cannot fan
// out into an unbounded number of goroutines and SQS API calls. When ctx is
// canceled, any message already picked up by a worker is still handled and
// deleted before this function returns.
func (r *sqsHandler) PollAndHandleMessages(ctx context.Context) {
	log.Println("SQSHandler: Starting to poll for messages at: " + *r.SQSQueueURL)
	messagesChn := make(chan *types.Message, 20)
	pollDone := make(chan struct{})
	go func() {
		defer close(pollDone)
		r.pollMessages(ctx, messagesChn)
	}()
	go r.cleanupClientQueues(ctx)

	var workers sync.WaitGroup
	for i := 0; i < r.workerCount(); i++ {
		workers.Add(1)
		go func() {
			defer workers.Done()
			for message := range messagesChn {
				// A message that arrives after the context is canceled
				// is left undeleted; SQS will redeliver it later.
				select {
				case <-ctx.Done():
					return
				default:
				}
				r.handleMessage(ctx, message)
				r.deleteMessage(ctx, message)
			}
		}()
	}
	// Stop the poller first, so nothing new can be added to messagesChn,
	// then let the workers finish the messages they already picked up.
	<-ctx.Done()
	<-pollDone
	close(messagesChn)
	workers.Wait()
}
